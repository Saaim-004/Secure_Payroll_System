"""scheduler.py - automatic payroll preparation on the 23rd of each month.

A background thread inside the server wakes up periodically. On or after the
23rd it prepares the payroll batch for the current month, exactly once:

* ``scheduler_runs`` has the month (YYYY-MM) as its primary key - the
  scheduler's own duplicate guard, written in the same transaction as the
  batch;
* ``payroll_batches`` has a unique index on the live batch of a month - the
  database-level guard that also covers batches prepared manually by HR.

The batch is always left in PENDING_FINANCE_APPROVAL. Nothing is paid or
signed until Finance authenticates with password + OTP and approves it.

Restart behaviour: both guards live in SQLite, so restarting the server never
creates a second batch, and if the server was down on the 23rd the first
check after it starts again (any day from the 23rd to month end) catches up.

Command line (run on the server machine):
    python scheduler.py status
    python scheduler.py trigger                      # run for the current month now
    python scheduler.py trigger --simulate-date 2027-01-23
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from datetime import date

import database as dbm
from audit import RESULT_FAILED, RESULT_SUCCESS
from errors import AppError, DuplicatePayrollError

SYSTEM_ACTOR = "SYSTEM"
TRIGGER_SCHEDULER = "SCHEDULER"
TRIGGER_LAB = "LAB_TRIGGER"


class PayrollScheduler:
    def __init__(self, db, payroll, audit, settings, today_provider=date.today,
                 clock=time.time):
        self._db = db
        self._payroll = payroll
        self._audit = audit
        self._settings = settings
        self._today = today_provider
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- background thread ---------------------------------------------------
    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="payroll-scheduler",
                                        daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _loop(self) -> None:
        # First check immediately: this is the catch-up after a restart.
        while True:
            try:
                self.run_once()
            except Exception as exc:   # the scheduler must survive any single failure
                print(f"[scheduler] check failed: {type(exc).__name__}", file=sys.stderr)
            if self._stop.wait(self._settings.scheduler_interval_seconds):
                return

    # ---- one check -----------------------------------------------------------
    def run_once(self, today: date | None = None, *, trigger: str = TRIGGER_SCHEDULER,
                 force: bool = False, requested_by: str | None = None) -> dict:
        """Prepare this month's batch if it is due and not already handled.

        ``today`` lets the laboratory trigger simulate a date; ``force`` runs
        even before the 23rd. Neither can bypass the duplicate guards.
        """
        today = today or self._today()
        month = today.strftime("%Y-%m")
        now = dbm.utc_iso(self._clock())
        who = f" (requested by {requested_by})" if requested_by else ""
        manual = trigger != TRIGGER_SCHEDULER

        if today.day < self._settings.payroll_day and not force:
            with self._db.transaction() as conn:
                dbm.set_scheduler_state(conn, "last_check_at", now, now)
                dbm.set_scheduler_state(conn, "last_check_result",
                                        f"NOT_DUE for {month}", now)
            return {"action": "NOT_DUE", "payroll_month": month, "batch_id": None,
                    "detail": f"Payroll for {month} is due on day "
                              f"{self._settings.payroll_day}; simulated/actual date is {today}."}

        try:
            with self._db.transaction() as conn:
                dbm.set_scheduler_state(conn, "last_check_at", now, now)
                run = dbm.get_scheduler_run(conn, month)
                if run is not None:
                    outcome = {
                        "action": "SKIPPED_DUPLICATE", "payroll_month": month,
                        "batch_id": run["batch_id"],
                        "detail": f"Duplicate guard: the scheduler already handled {month} "
                                  f"at {run['triggered_at']} ({run['outcome']})."}
                    if manual:
                        self._audit.log(actor=SYSTEM_ACTOR, role="SYSTEM",
                                        action="SCHEDULER_RUN", result=RESULT_SUCCESS,
                                        record_id=month, conn=conn,
                                        description=f"{trigger}{who}: duplicate prevented, "
                                                    f"{month} already handled")
                else:
                    try:
                        batch = self._payroll.prepare_in_transaction(
                            conn, month, actor=SYSTEM_ACTOR, role="SYSTEM", via=trigger,
                            client_ip=None)
                        dbm.insert_scheduler_run(conn, month, trigger, now, batch["batch_id"],
                                                 "BATCH_CREATED")
                        outcome = {
                            "action": "BATCH_CREATED", "payroll_month": month,
                            "batch_id": batch["batch_id"],
                            "detail": f"Batch #{batch['batch_id']} prepared for {month} with "
                                      f"{batch['employee_count']} employee(s); status "
                                      f"{batch['status']}."}
                        description = f"{trigger}{who}: batch #{batch['batch_id']} created"
                    except DuplicatePayrollError as exc:
                        existing = dbm.get_live_batch_for_month(conn, month)
                        batch_id = existing["batch_id"] if existing else None
                        dbm.insert_scheduler_run(conn, month, trigger, now, batch_id,
                                                 "BATCH_ALREADY_EXISTS")
                        outcome = {"action": "SKIPPED_DUPLICATE", "payroll_month": month,
                                   "batch_id": batch_id,
                                   "detail": f"Duplicate guard: {exc.message}"}
                        description = f"{trigger}{who}: duplicate prevented, batch exists"
                    self._audit.log(actor=SYSTEM_ACTOR, role="SYSTEM", action="SCHEDULER_RUN",
                                    result=RESULT_SUCCESS, record_id=month, conn=conn,
                                    description=description)
                dbm.set_scheduler_state(conn, "last_check_result",
                                        f"{outcome['action']} for {month}", now)
        except AppError as exc:   # e.g. no eligible employees, or tampering detected
            self._audit.log(actor=SYSTEM_ACTOR, role="SYSTEM", action="SCHEDULER_RUN",
                            result=RESULT_FAILED, record_id=month,
                            description=f"{trigger}{who}: {exc.message}"[:300])
            with self._db.transaction() as conn:
                dbm.set_scheduler_state(conn, "last_check_at", now, now)
                dbm.set_scheduler_state(conn, "last_check_result", f"FAILED for {month}", now)
            outcome = {"action": "FAILED", "payroll_month": month, "batch_id": None,
                       "detail": exc.message}
        return outcome

    # ---- status --------------------------------------------------------------
    def status(self) -> dict:
        today = self._today()
        month = today.strftime("%Y-%m")
        day = self._settings.payroll_day
        with self._db.read() as conn:
            state = dbm.get_scheduler_state(conn)
            runs = [dict(row) for row in dbm.list_scheduler_runs(conn)]
            handled = dbm.get_scheduler_run(conn, month) is not None
            live = dbm.get_live_batch_for_month(conn, month)
        if handled or live is not None:
            year, mon = (today.year + 1, 1) if today.month == 12 else (today.year,
                                                                       today.month + 1)
            next_run = date(year, mon, day).isoformat()
        elif today.day >= day:
            next_run = "at the next scheduler check (due now)"
        else:
            next_run = date(today.year, today.month, day).isoformat()
        return {
            "thread_running": self.running,
            "payroll_day": day,
            "check_interval_seconds": self._settings.scheduler_interval_seconds,
            "today": today.isoformat(),
            "current_month": month,
            "current_month_batch": ({"batch_id": live["batch_id"], "status": live["status"],
                                     "prepared_via": live["prepared_via"]} if live else None),
            "next_automatic_run": next_run,
            "last_check_at": state.get("last_check_at"),
            "last_check_result": state.get("last_check_result"),
            "recent_runs": runs,
        }


def _print_status(status: dict) -> None:
    print("Payroll scheduler status")
    print("------------------------")
    for key in ("thread_running", "payroll_day", "check_interval_seconds", "today",
                "current_month", "current_month_batch", "next_automatic_run",
                "last_check_at", "last_check_result"):
        print(f"  {key:<26}: {status[key]}")
    print("  recent runs (duplicate guard table scheduler_runs):")
    if not status["recent_runs"]:
        print("    (none yet)")
    for run in status["recent_runs"]:
        print(f"    {run['payroll_month']}  {run['trigger_type']:<11} "
              f"{run['outcome']:<21} batch={run['batch_id']}  at {run['triggered_at']}")


def main(argv: list[str] | None = None) -> int:
    from app import build_context
    from config import load_settings

    parser = argparse.ArgumentParser(description="Payroll scheduler laboratory commands")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="show scheduler state and duplicate-guard table")
    trigger = sub.add_parser("trigger", help="run the scheduler check now (lab demo)")
    trigger.add_argument("--simulate-date", metavar="YYYY-MM-DD",
                         help="pretend today is this date (e.g. the 23rd of a month)")
    args = parser.parse_args(argv)

    try:
        ctx = build_context(load_settings())
    except Exception as exc:
        print(f"Cannot open the payroll system: {exc}")
        return 1
    if args.command == "status":
        status = ctx.scheduler.status()
        status["thread_running"] = "n/a (this command is not the server process)"
        _print_status(status)
        return 0
    simulated = None
    if args.simulate_date:
        try:
            simulated = date.fromisoformat(args.simulate_date)
        except ValueError:
            print("--simulate-date must be in YYYY-MM-DD format")
            return 2
    outcome = ctx.scheduler.run_once(today=simulated, trigger=TRIGGER_LAB,
                                     force=simulated is None,
                                     requested_by="server console")
    print(f"Scheduler result : {outcome['action']}")
    print(f"Payroll month    : {outcome['payroll_month']}")
    print(f"Batch            : {outcome['batch_id']}")
    print(f"Detail           : {outcome['detail']}")
    return 0 if outcome["action"] != "FAILED" else 1


if __name__ == "__main__":
    sys.exit(main())
