"""Monthly payroll scheduler: 23rd-of-month rule, duplicate guard, restarts."""
from __future__ import annotations

import contextlib
import io
import os
import time
import unittest
from datetime import date

from tests.base import FreshLabTestCase
from tests.helpers import (EMPLOYEE_USER, FINANCE_USER, HR_USER, LabEnvironment)
import scheduler as scheduler_module


class SchedulerTests(FreshLabTestCase):
    def setUp(self) -> None:
        super().setUp()
        today = date.today()
        self.month = self.lab.current_month
        self.day = lambda number: date(today.year, today.month, number)

    def _batches(self) -> list:
        return self.lab.sql("SELECT * FROM payroll_batches WHERE payroll_month = ?",
                            (self.month,))

    def test_nothing_happens_before_the_23rd(self):
        for number in (1, 15, 22):
            self.assertEqual(self.lab.ctx.scheduler.run_once(today=self.day(number))["action"],
                             "NOT_DUE")
        self.assertEqual(self._batches(), [])

    def test_batch_is_prepared_on_the_23rd_and_left_pending(self):
        outcome = self.lab.ctx.scheduler.run_once(today=self.day(23))
        self.assertEqual(outcome["action"], "BATCH_CREATED")
        batches = self._batches()
        self.assertEqual(len(batches), 1)
        self.assertEqual(batches[0]["status"], "PENDING_FINANCE_APPROVAL")
        self.assertEqual(batches[0]["prepared_by"], "SYSTEM")
        self.assertEqual(batches[0]["prepared_via"], "SCHEDULER")
        self.assertEqual(batches[0]["employee_count"], 10)
        self.assertIsNone(batches[0]["batch_signature"])
        run = self.lab.sql("SELECT * FROM scheduler_runs WHERE payroll_month = ?",
                           (self.month,))[0]
        self.assertEqual(run["outcome"], "BATCH_CREATED")
        self.assertTrue(self.lab.audit_actions("SCHEDULER_RUN", "SUCCESS"))

    def test_duplicate_guard_prevents_a_second_batch(self):
        scheduler = self.lab.ctx.scheduler
        first = scheduler.run_once(today=self.day(23))
        for number in (23, 23, 24, 28):
            again = scheduler.run_once(today=self.day(number))
            self.assertEqual(again["action"], "SKIPPED_DUPLICATE")
            self.assertEqual(again["batch_id"], first["batch_id"])
        self.assertEqual(len(self._batches()), 1)

    def test_catch_up_when_the_server_was_down_on_the_23rd(self):
        outcome = self.lab.ctx.scheduler.run_once(today=self.day(26))
        self.assertEqual(outcome["action"], "BATCH_CREATED")
        self.assertEqual(len(self._batches()), 1)

    def test_guard_survives_a_server_restart(self):
        first = self.lab.ctx.scheduler.run_once(today=self.day(23))
        self.lab.stop_server()
        self.lab.start_server()
        again = self.lab.ctx.scheduler.run_once(today=self.day(24))
        self.assertEqual(again["action"], "SKIPPED_DUPLICATE")
        self.assertEqual(again["batch_id"], first["batch_id"])
        self.assertEqual(len(self._batches()), 1)

    def test_scheduler_respects_a_batch_prepared_manually_by_hr(self):
        hr = self.lab.login(HR_USER)
        manual = hr.request("prepare_payroll", month=self.month)["batch_id"]
        outcome = self.lab.ctx.scheduler.run_once(today=self.day(23))
        self.assertEqual(outcome["action"], "SKIPPED_DUPLICATE")
        self.assertEqual(outcome["batch_id"], manual)
        self.assertEqual(len(self._batches()), 1)

    def test_hr_cannot_duplicate_a_scheduled_batch(self):
        self.lab.ctx.scheduler.run_once(today=self.day(23))
        self.assertRefused("DUPLICATE_PAYROLL", self.lab.login(HR_USER).request,
                           "prepare_payroll", month=self.month)

    def test_scheduled_batch_still_needs_finance_otp_and_signature(self):
        batch_id = self.lab.ctx.scheduler.run_once(today=self.day(23))["batch_id"]
        finance = self.lab.login(FINANCE_USER)
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "approve_payroll",
                           batch_id=batch_id)
        self.lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        self.assertEqual(finance.request("approve_payroll", batch_id=batch_id)["status"],
                         "APPROVED")
        employee = self.lab.login(EMPLOYEE_USER)
        self.assertTrue(employee.verify_slip(employee.request("my_slip", month=self.month)))

    def test_rejected_scheduled_batch_is_not_recreated_automatically(self):
        batch_id = self.lab.ctx.scheduler.run_once(today=self.day(23))["batch_id"]
        self.lab.login(FINANCE_USER).request("reject_payroll", batch_id=batch_id,
                                             reason="attendance incomplete")
        self.assertEqual(self.lab.ctx.scheduler.run_once(today=self.day(24))["action"],
                         "SKIPPED_DUPLICATE")
        # HR decides when to prepare it again.
        self.assertEqual(self.lab.login(HR_USER).request(
            "prepare_payroll", month=self.month)["status"], "PENDING_FINANCE_APPROVAL")

    def test_lab_trigger_and_status_through_the_client(self):
        hr = self.lab.login(HR_USER)
        before = hr.request("scheduler_status")
        self.assertEqual(before["payroll_day"], 23)
        self.assertIsNone(before["current_month_batch"])
        self.assertEqual(before["recent_runs"], [])
        outcome = hr.request("scheduler_trigger")              # force for the current month
        self.assertEqual(outcome["action"], "BATCH_CREATED")
        self.assertEqual(hr.request("scheduler_trigger")["action"], "SKIPPED_DUPLICATE")
        after = hr.request("scheduler_status")
        self.assertEqual(after["current_month_batch"]["status"], "PENDING_FINANCE_APPROVAL")
        self.assertEqual(after["current_month_batch"]["prepared_via"], "LAB_TRIGGER")
        self.assertEqual(len(after["recent_runs"]), 1)
        self.assertRefused("ACCESS_DENIED", self.lab.login(EMPLOYEE_USER).request,
                           "scheduler_trigger")
        self.assertRefused("ACCESS_DENIED", self.lab.login(FINANCE_USER).request,
                           "scheduler_trigger")

    def test_simulated_date_through_the_client(self):
        hr = self.lab.login(HR_USER)
        self.assertEqual(hr.request("scheduler_trigger",
                                    simulate_date=self.day(22).isoformat())["action"],
                         "NOT_DUE")
        self.assertEqual(hr.request("scheduler_trigger",
                                    simulate_date=self.day(23).isoformat())["action"],
                         "BATCH_CREATED")
        self.assertRefused("VALIDATION_ERROR", hr.request, "scheduler_trigger",
                           simulate_date="23/12/2026")

    def test_command_line_status_and_trigger(self):
        """python scheduler.py status / trigger (run on the server machine)."""
        environment = {"PAYROLL_HOME": str(self.lab.settings.root), "PAYROLL_RSA_BITS": "2048"}
        previous = {key: os.environ.get(key) for key in environment}
        os.environ.update(environment)
        try:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(scheduler_module.main(["trigger"]), 0)
                self.assertEqual(scheduler_module.main(["trigger"]), 0)
                self.assertEqual(scheduler_module.main(["status"]), 0)
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        text = output.getvalue()
        self.assertIn("BATCH_CREATED", text)
        self.assertIn("SKIPPED_DUPLICATE", text)
        self.assertIn("Payroll scheduler status", text)
        self.assertEqual(len(self._batches()), 1)


class BackgroundThreadTests(unittest.TestCase):
    def test_timer_thread_prepares_payroll_without_any_request(self):
        today = date.today()
        simulated = date(today.year, today.month, 23)
        lab = LabEnvironment(scheduler=True, today_provider=lambda: simulated)
        try:
            self.assertTrue(lab.ctx.scheduler.running)
            deadline = time.time() + 10
            rows: list = []
            while time.time() < deadline and not rows:
                time.sleep(0.1)
                rows = lab.sql("SELECT status, prepared_via FROM payroll_batches "
                               "WHERE payroll_month = ?", (lab.current_month,))
            self.assertEqual([tuple(row) for row in rows],
                             [("PENDING_FINANCE_APPROVAL", "SCHEDULER")])
            time.sleep(1.0)                                   # several more timer ticks
            count = lab.sql("SELECT COUNT(*) FROM payroll_batches WHERE payroll_month = ?",
                            (lab.current_month,))[0][0]
            self.assertEqual(count, 1)
        finally:
            lab.stop()
        self.assertFalse(lab.ctx.scheduler.running)

    def test_thread_does_nothing_before_the_23rd(self):
        today = date.today()
        simulated = date(today.year, today.month, 10)
        lab = LabEnvironment(scheduler=True, today_provider=lambda: simulated)
        try:
            time.sleep(0.8)
            count = lab.sql("SELECT COUNT(*) FROM payroll_batches WHERE payroll_month = ?",
                            (lab.current_month,))[0][0]
            self.assertEqual(count, 0)
            status = lab.login(HR_USER).request("scheduler_status")
            self.assertTrue(status["thread_running"])
            self.assertIn("NOT_DUE", status["last_check_result"])
        finally:
            lab.stop()


if __name__ == "__main__":
    unittest.main()
