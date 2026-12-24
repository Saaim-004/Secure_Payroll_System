"""payroll.py - payroll calculation, batches, approval, signing and integrity.

Formula (from the proposal)
---------------------------
    net salary = gross salary - (absence deductions + statutory deductions)

    absence deduction   = gross / working days in month * days absent
    statutory deduction = (gross - absence deduction) * laboratory rate

The statutory rate is a fixed LABORATORY figure from ``config.py``. It does
not represent real Pakistani income-tax or social-security rules.

Three independent protections on every salary record
----------------------------------------------------
1. AES-256-GCM on each amount (confidentiality + per-field authentication).
2. HMAC-SHA256 over the canonical record, keyed with a key that is not in the
   database (detects any edit, including edits to unencrypted attendance
   columns and edits by someone who holds the data-encryption key).
3. RSA-PSS signature added when Finance approves (proves approval; an
   employee can verify it with the public key alone).
"""
from __future__ import annotations

import calendar
import sqlite3
import time
from dataclasses import dataclass
from datetime import date
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

import database as dbm
from audit import RESULT_DENIED, RESULT_FAILED, RESULT_SUCCESS
from config import STATUS_APPROVED, STATUS_PENDING
from errors import (AccessDenied, DuplicatePayrollError, InvalidState, NotFound,
                    TamperingDetected, ValidationError)
from security import (SIGNATURE_ALGORITHM, DecryptionError, canonical_json, field_aad,
                      sha256_hex)

TWO_PLACES = Decimal("0.01")
SLIP_VERSION = 1
_AMOUNT_COLUMNS = ("gross_salary", "absence_deduction", "statutory_deduction", "net_salary")


# ------------------------------------------------------- pure functions ----
def money(value: Decimal) -> str:
    """Fixed two-decimal text form; used for storage, HMAC and signatures."""
    return str(Decimal(value).quantize(TWO_PLACES, rounding=ROUND_HALF_UP))


def month_range(month: str) -> tuple[date, date]:
    try:
        year, mon = int(month[:4]), int(month[5:7])
        last_day = calendar.monthrange(year, mon)[1]
    except (ValueError, IndexError, calendar.IllegalMonthError) as exc:
        raise ValidationError("Month must be in YYYY-MM format") from exc
    return date(year, mon, 1), date(year, mon, last_day)


def is_working_day(day: date) -> bool:
    """Laboratory calendar: Monday-Friday, no public holidays."""
    return day.weekday() < 5


def working_days_in_month(month: str) -> int:
    first, last = month_range(month)
    return sum(1 for d in range(first.day, last.day + 1)
               if is_working_day(date(first.year, first.month, d)))


@dataclass(frozen=True)
class SalaryComputation:
    gross_salary: Decimal
    working_days: int
    days_present: int
    days_absent: int
    days_leave: int
    statutory_rate: Decimal
    absence_deduction: Decimal
    statutory_deduction: Decimal
    net_salary: Decimal


def compute_salary(gross: Decimal, working_days: int, days_absent: int, days_leave: int,
                   statutory_rate: Decimal) -> SalaryComputation:
    """Apply the proposal's formula. Paid leave carries no deduction; working
    days without an attendance mark are treated as present."""
    if working_days <= 0:
        raise ValueError("working_days must be positive")
    if gross <= 0:
        raise ValueError("gross salary must be positive")
    absent = max(0, min(int(days_absent), working_days))
    leave = max(0, min(int(days_leave), working_days - absent))
    present = working_days - absent - leave
    absence = (gross * absent / working_days).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    statutory = ((gross - absence) * statutory_rate).quantize(TWO_PLACES,
                                                             rounding=ROUND_HALF_UP)
    net = max(Decimal("0.00"), gross - (absence + statutory))
    return SalaryComputation(gross.quantize(TWO_PLACES), working_days, present, absent, leave,
                             statutory_rate, absence, statutory, net.quantize(TWO_PLACES))


def integrity_payload(batch_id: int, employee_id: int, month: str, working_days: int,
                      days_present: int, days_absent: int, days_leave: int,
                      statutory_rate: str, amounts: dict) -> dict:
    """Canonical content covered by the record HMAC."""
    return {
        "batch_id": batch_id, "employee_id": employee_id, "payroll_month": month,
        "working_days": working_days, "days_present": days_present,
        "days_absent": days_absent, "days_leave": days_leave,
        "statutory_rate": statutory_rate,
        "gross_salary": amounts["gross_salary"],
        "absence_deduction": amounts["absence_deduction"],
        "statutory_deduction": amounts["statutory_deduction"],
        "net_salary": amounts["net_salary"],
    }


# -------------------------------------------------------------- service ----
class PayrollService:
    def __init__(self, db, keystore, audit, settings, clock=time.time):
        self._db = db
        self._keys = keystore
        self._audit = audit
        self._settings = settings
        self._clock = clock

    def _now(self) -> str:
        return dbm.utc_iso(self._clock())

    # ---- gross salary (salary_structures / salary_changes) -----------------
    def encrypt_amount(self, table: str, column: str, amount: Decimal, *row_ids) -> str:
        return self._keys.encrypt_field(money(amount), field_aad(table, column, *row_ids))

    def decrypt_amount(self, table: str, column: str, token, *row_ids) -> Decimal:
        try:
            return Decimal(self._keys.decrypt_field(token, field_aad(table, column, *row_ids)))
        except (DecryptionError, InvalidOperation) as exc:
            raise TamperingDetected(
                f"TAMPERING DETECTED: {table}.{column} for row {row_ids} failed AES-GCM "
                "authentication (the stored value was modified or replaced).",
                record_id=f"{table}:{':'.join(map(str, row_ids))}") from exc

    def current_gross(self, conn, employee_id: int) -> Decimal | None:
        structure = dbm.get_salary_structure(conn, employee_id)
        if structure is None:
            return None
        return self.decrypt_amount("salary_structures", "gross_salary",
                                   structure["gross_salary_enc"], employee_id)

    # ---- preparation -------------------------------------------------------
    def prepare_batch(self, month: str, *, actor: str, role: str, via: str = "MANUAL",
                      client_ip: str | None = None) -> dict:
        """Create the payroll batch for ``month`` in PENDING_FINANCE_APPROVAL."""
        try:
            with self._db.transaction() as conn:
                return self.prepare_in_transaction(conn, month, actor=actor, role=role,
                                                   via=via, client_ip=client_ip)
        except DuplicatePayrollError as exc:
            self._audit.log(actor=actor, role=role, action="PAYROLL_GENERATION",
                            result=RESULT_FAILED, record_id=month, client_ip=client_ip,
                            description=f"duplicate prevented: {exc.message}")
            raise
        except TamperingDetected as exc:
            self._report_tampering(exc, actor, role, client_ip)
            raise

    def prepare_in_transaction(self, conn, month: str, *, actor: str, role: str, via: str,
                               client_ip: str | None) -> dict:
        first, last = month_range(month)
        existing = dbm.get_live_batch_for_month(conn, month)
        if existing is not None:
            raise DuplicatePayrollError(
                f"Payroll for {month} already exists (batch #{existing['batch_id']}, "
                f"status {existing['status']}).")
        now = self._now()
        try:
            batch_id = dbm.insert_batch(conn, month, actor, via, now, None)
        except sqlite3.IntegrityError as exc:   # unique index: a concurrent writer won
            raise DuplicatePayrollError(f"Payroll for {month} already exists.") from exc

        working_days = working_days_in_month(month)
        rate = self._settings.statutory_rate
        total_net = Decimal("0.00")
        count = 0
        skipped: list[str] = []
        for employee in dbm.list_employees(conn, active_only=True):
            employee_id = employee["employee_id"]
            gross = self.current_gross(conn, employee_id)
            if gross is None or employee["join_date"] > last.isoformat():
                skipped.append(employee["employee_code"])
                continue
            marks = dbm.attendance_counts(conn, employee_id, first.isoformat(),
                                          last.isoformat())
            result = compute_salary(gross, working_days, marks["ABSENT"], marks["LEAVE"], rate)
            amounts = {name: money(getattr(result, name)) for name in _AMOUNT_COLUMNS}
            payload = integrity_payload(batch_id, employee_id, month, result.working_days,
                                        result.days_present, result.days_absent,
                                        result.days_leave, str(rate), amounts)
            record = {
                "batch_id": batch_id, "employee_id": employee_id,
                "employee_code": employee["employee_code"],
                "employee_name": employee["full_name"], "payroll_month": month,
                "working_days": result.working_days, "days_present": result.days_present,
                "days_absent": result.days_absent, "days_leave": result.days_leave,
                "statutory_rate": str(rate),
                "record_hmac": self._keys.record_hmac(payload), "created_at": now,
            }
            for name in _AMOUNT_COLUMNS:
                record[name + "_enc"] = self._keys.encrypt_field(
                    amounts[name], field_aad("salary_records", name, batch_id, employee_id))
            dbm.insert_salary_record(conn, record)
            total_net += result.net_salary
            count += 1

        if count == 0:
            raise InvalidState("No eligible employees: an active employee needs an approved "
                               "salary before payroll can be prepared.")
        notes = None
        if skipped:
            notes = "Skipped (no approved salary or joined later): " + ", ".join(skipped)
        dbm.finalise_batch_totals(
            conn, batch_id, count,
            self._keys.encrypt_field(money(total_net),
                                     field_aad("payroll_batches", "total_net", batch_id)),
            notes)
        self._audit.log(actor=actor, role=role, action="PAYROLL_GENERATION",
                        result=RESULT_SUCCESS, record_id=f"batch:{batch_id}",
                        client_ip=client_ip, conn=conn,
                        description=f"payroll {month} prepared via {via} for {count} "
                                    f"employee(s); status {STATUS_PENDING}")
        return {"batch_id": batch_id, "payroll_month": month, "status": STATUS_PENDING,
                "employee_count": count, "skipped": skipped, "prepared_via": via}

    # ---- reading and verifying records --------------------------------------
    def _decrypt_and_check(self, row) -> dict:
        """Decrypt one salary record and verify its HMAC. Raises on tampering."""
        record_id = row["record_id"]
        amounts = {}
        try:
            for name in _AMOUNT_COLUMNS:
                amounts[name] = self._keys.decrypt_field(
                    row[name + "_enc"],
                    field_aad("salary_records", name, row["batch_id"], row["employee_id"]))
        except DecryptionError as exc:
            raise TamperingDetected(
                f"TAMPERING DETECTED: salary record #{record_id} ({row['employee_code']}, "
                f"{row['payroll_month']}) failed AES-GCM authentication - an encrypted "
                "amount was modified or replaced directly in the database.",
                record_id=record_id) from exc
        payload = integrity_payload(row["batch_id"], row["employee_id"], row["payroll_month"],
                                    row["working_days"], row["days_present"],
                                    row["days_absent"], row["days_leave"],
                                    row["statutory_rate"], amounts)
        if not self._keys.verify_record_hmac(payload, row["record_hmac"]):
            raise TamperingDetected(
                f"TAMPERING DETECTED: salary record #{record_id} ({row['employee_code']}, "
                f"{row['payroll_month']}) failed HMAC-SHA256 integrity verification - "
                "the stored record no longer matches its integrity value.",
                record_id=record_id)
        return payload

    @staticmethod
    def _slip_document(row, payload: dict, status: str, approved_by, approved_at) -> dict:
        """The exact document that is signed and shown to the employee."""
        return {
            "slip_version": SLIP_VERSION,
            "record_id": row["record_id"], "batch_id": row["batch_id"],
            "employee_id": row["employee_id"], "employee_code": row["employee_code"],
            "employee_name": row["employee_name"], "payroll_month": row["payroll_month"],
            "working_days": payload["working_days"], "days_present": payload["days_present"],
            "days_absent": payload["days_absent"], "days_leave": payload["days_leave"],
            "gross_salary": payload["gross_salary"],
            "absence_deduction": payload["absence_deduction"],
            "statutory_rate": payload["statutory_rate"],
            "statutory_deduction": payload["statutory_deduction"],
            "net_salary": payload["net_salary"],
            "approval_status": status, "approved_by": approved_by, "approved_at": approved_at,
        }

    def _verified_slip(self, row, batch) -> tuple[dict, str | None]:
        """Full verification chain for one record: AES-GCM, HMAC, RSA-PSS."""
        payload = self._decrypt_and_check(row)
        if batch["status"] != STATUS_APPROVED:
            return self._slip_document(row, payload, batch["status"], None, None), None
        slip = self._slip_document(row, payload, STATUS_APPROVED, batch["approved_by"],
                                   batch["approved_at"])
        signature = row["slip_signature"]
        if not signature or not self._keys.verify_document(slip, signature):
            raise TamperingDetected(
                f"TAMPERING DETECTED: salary record #{row['record_id']} is marked APPROVED "
                "but does not carry a valid Finance RSA-PSS signature.",
                record_id=row["record_id"])
        return slip, signature

    def _report_tampering(self, exc: TamperingDetected, actor, role, client_ip) -> None:
        self._audit.log(actor=actor, role=role, action="INTEGRITY_FAILURE",
                        result=RESULT_FAILED, record_id=exc.record_id, client_ip=client_ip,
                        description=exc.message)
        exc.reported = True

    def _slip_response(self, slip: dict, signature: str | None) -> dict:
        return {
            "slip": slip, "signature": signature,
            "signature_algorithm": SIGNATURE_ALGORITHM if signature else None,
            "signing_key_fingerprint": self._keys.signing_fingerprint,
            "integrity_check": "AES-256-GCM and HMAC-SHA256 verified by server",
        }

    def slip_for_employee(self, employee_id: int, month: str, *, actor: str, role: str,
                          client_ip: str | None) -> dict:
        with self._db.read() as conn:
            row = dbm.get_live_record_for_employee(conn, employee_id, month)
            batch = dbm.get_batch(conn, row["batch_id"]) if row else None
        if row is None:
            raise NotFound(f"No salary slip is available for {month}.")
        try:
            slip, signature = self._verified_slip(row, batch)
        except TamperingDetected as exc:
            self._report_tampering(exc, actor, role, client_ip)
            raise
        self._audit.log(actor=actor, role=role, action="SLIP_ACCESS", result=RESULT_SUCCESS,
                        record_id=f"record:{row['record_id']}", client_ip=client_ip,
                        description=f"salary slip {month} viewed; integrity verified")
        return self._slip_response(slip, signature)

    def slips_for_employee(self, employee_id: int) -> list[dict]:
        with self._db.read() as conn:
            rows = dbm.list_slip_months_for_employee(conn, employee_id)
        return [{"payroll_month": r["payroll_month"], "batch_id": r["batch_id"],
                 "approval_status": r["status"], "approved_at": r["approved_at"]}
                for r in rows]

    # ---- batch views ---------------------------------------------------------
    def list_batches(self) -> list[dict]:
        result = []
        with self._db.read() as conn:
            batches = dbm.list_batches(conn)
        for batch in batches:
            item = {key: batch[key] for key in (
                "batch_id", "payroll_month", "status", "prepared_by", "prepared_via",
                "prepared_at", "employee_count", "approved_by", "approved_at",
                "rejected_by", "rejection_reason")}
            try:
                item["total_net"] = money(self.decrypt_amount(
                    "payroll_batches", "total_net", batch["total_net_enc"], batch["batch_id"]))
            except TamperingDetected:
                item["total_net"] = "TAMPERED"
            result.append(item)
        return result

    def _batch_manifest(self, batch, approved_by, approved_at, entries: list[dict],
                        total_net: str) -> dict:
        return {"batch_id": batch["batch_id"], "payroll_month": batch["payroll_month"],
                "approved_by": approved_by, "approved_at": approved_at,
                "employee_count": len(entries), "total_net": total_net, "records": entries}

    def batch_details(self, batch_id: int, *, actor: str, role: str,
                      client_ip: str | None) -> dict:
        """Decrypt and verify every record of a batch; tampered rows are
        reported individually and their values are withheld."""
        with self._db.read() as conn:
            batch = dbm.get_batch(conn, batch_id)
            rows = dbm.list_salary_records(conn, batch_id) if batch else []
        if batch is None:
            raise NotFound(f"Payroll batch #{batch_id} does not exist.")
        records, entries, problems = [], [], []
        total = Decimal("0.00")
        for row in rows:
            try:
                slip, signature = self._verified_slip(row, batch)
            except TamperingDetected as exc:
                self._report_tampering(exc, actor, role, client_ip)
                problems.append(exc.message)
                records.append({"record_id": row["record_id"],
                                "employee_code": row["employee_code"],
                                "employee_name": row["employee_name"],
                                "integrity": "TAMPERED"})
                continue
            total += Decimal(slip["net_salary"])
            entries.append({"record_id": row["record_id"], "employee_id": row["employee_id"],
                            "record_hmac": row["record_hmac"],
                            "slip_sha256": sha256_hex(canonical_json(slip))})
            records.append({**{k: slip[k] for k in (
                "record_id", "employee_code", "employee_name", "working_days", "days_present",
                "days_absent", "days_leave", "gross_salary", "absence_deduction",
                "statutory_deduction", "net_salary")},
                "integrity": "OK", "signed": signature is not None})

        try:
            stored_total = money(self.decrypt_amount(
                "payroll_batches", "total_net", batch["total_net_enc"], batch_id))
        except TamperingDetected as exc:
            self._report_tampering(exc, actor, role, client_ip)
            problems.append(exc.message)
            stored_total = None
        if len(rows) != batch["employee_count"]:
            problems.append(f"TAMPERING DETECTED: batch #{batch_id} should contain "
                            f"{batch['employee_count']} record(s) but {len(rows)} were found.")
        elif stored_total is not None and not problems and stored_total != money(total):
            problems.append(f"TAMPERING DETECTED: batch #{batch_id} total does not match the "
                            "sum of its salary records.")

        signature_valid = None
        if batch["status"] == STATUS_APPROVED:
            manifest = self._batch_manifest(batch, batch["approved_by"], batch["approved_at"],
                                            entries, money(total))
            signature_valid = (not problems and bool(batch["batch_signature"])
                               and self._keys.verify_document(manifest,
                                                              batch["batch_signature"]))
            if not signature_valid and not problems:
                problems.append(f"TAMPERING DETECTED: the RSA-PSS signature of batch "
                                f"#{batch_id} is not valid for its current contents.")
                self._audit.log(actor=actor, role=role, action="INTEGRITY_FAILURE",
                                result=RESULT_FAILED, record_id=f"batch:{batch_id}",
                                client_ip=client_ip, description=problems[-1])
        summary = {key: batch[key] for key in (
            "batch_id", "payroll_month", "status", "prepared_by", "prepared_via",
            "prepared_at", "employee_count", "notes", "approved_by", "approved_at",
            "rejected_by", "rejected_at", "rejection_reason", "signature_algorithm")}
        summary.update({"total_net": stored_total, "records": records,
                        "integrity_ok": not problems, "problems": problems,
                        "batch_signature_valid": signature_valid,
                        "signing_key_fingerprint": self._keys.signing_fingerprint})
        return summary

    # ---- Finance decisions ---------------------------------------------------
    def approve_batch(self, batch_id: int, *, approver: str, role: str,
                      client_ip: str | None,
                      authorisation: str = "password + OTP step-up") -> dict:
        """Verify, approve and RSA-sign a batch in one transaction.

        Separation of duties: whoever prepared the batch can never approve
        it, even if that user has since been given the Finance role.
        """
        try:
            with self._db.transaction() as conn:
                batch = dbm.get_batch(conn, batch_id)
                if batch is None:
                    raise NotFound(f"Payroll batch #{batch_id} does not exist.")
                if batch["status"] != STATUS_PENDING:
                    raise InvalidState(f"Batch #{batch_id} is {batch['status']}; only a "
                                       f"{STATUS_PENDING} batch can be approved.")
                if batch["prepared_by"] == approver:
                    raise AccessDenied("Separation of duties: the user who prepared a "
                                       "payroll batch cannot approve it.")
                rows = dbm.list_salary_records(conn, batch_id)
                if not rows or len(rows) != batch["employee_count"]:
                    raise TamperingDetected(
                        f"TAMPERING DETECTED: batch #{batch_id} should contain "
                        f"{batch['employee_count']} record(s) but {len(rows)} were found.",
                        record_id=f"batch:{batch_id}")
                # Any exception below rolls back every signature written so far.
                return self._sign_batch(conn, batch, rows, approver, role, client_ip,
                                        authorisation)
        except (NotFound, InvalidState, AccessDenied, TamperingDetected) as failure:
            if isinstance(failure, TamperingDetected):
                self._report_tampering(failure, approver, role, client_ip)
            self._audit.log(actor=approver, role=role, action="PAYROLL_APPROVAL",
                            result=RESULT_DENIED if isinstance(failure, AccessDenied)
                            else RESULT_FAILED,
                            record_id=f"batch:{batch_id}", client_ip=client_ip,
                            description=f"approval refused: {failure.message}"[:300])
            raise

    def _sign_batch(self, conn, batch, rows, approver: str, role: str,
                    client_ip: str | None, authorisation: str) -> dict:
        batch_id = batch["batch_id"]
        approved_at = self._now()
        entries = []
        total = Decimal("0.00")
        for row in rows:
            payload = self._decrypt_and_check(row)          # refuse to sign tampered data
            slip = self._slip_document(row, payload, STATUS_APPROVED, approver, approved_at)
            dbm.set_slip_signature(conn, row["record_id"], self._keys.sign_document(slip),
                                   approved_at)
            total += Decimal(payload["net_salary"])
            entries.append({"record_id": row["record_id"], "employee_id": row["employee_id"],
                            "record_hmac": row["record_hmac"],
                            "slip_sha256": sha256_hex(canonical_json(slip))})
        stored_total = money(self.decrypt_amount("payroll_batches", "total_net",
                                                 batch["total_net_enc"], batch_id))
        if stored_total != money(total):
            raise TamperingDetected(
                f"TAMPERING DETECTED: batch #{batch_id} total does not match the sum of its "
                "salary records.", record_id=f"batch:{batch_id}")
        manifest = self._batch_manifest(batch, approver, approved_at, entries, money(total))
        dbm.mark_batch_approved(conn, batch_id, approver, approved_at,
                                self._keys.sign_document(manifest), SIGNATURE_ALGORITHM)
        self._audit.log(actor=approver, role=role, action="PAYROLL_APPROVAL",
                        result=RESULT_SUCCESS, record_id=f"batch:{batch_id}",
                        client_ip=client_ip, conn=conn,
                        description=f"payroll {batch['payroll_month']} approved; "
                                    f"authorisation: {authorisation}")
        self._audit.log(actor=approver, role=role, action="DIGITAL_SIGNATURE",
                        result=RESULT_SUCCESS, record_id=f"batch:{batch_id}",
                        client_ip=client_ip, conn=conn,
                        description=f"{SIGNATURE_ALGORITHM} applied to batch manifest and "
                                    f"{len(entries)} salary slip(s); key "
                                    f"{self._keys.signing_fingerprint}")
        return {"batch_id": batch_id, "payroll_month": batch["payroll_month"],
                "status": STATUS_APPROVED, "approved_by": approver,
                "approved_at": approved_at, "slips_signed": len(entries),
                "total_net": money(total), "signature_algorithm": SIGNATURE_ALGORITHM,
                "signing_key_fingerprint": self._keys.signing_fingerprint}

    def reject_batch(self, batch_id: int, reason: str, *, actor: str, role: str,
                     client_ip: str | None) -> dict:
        with self._db.transaction() as conn:
            batch = dbm.get_batch(conn, batch_id)
            if batch is None:
                raise NotFound(f"Payroll batch #{batch_id} does not exist.")
            if batch["status"] != STATUS_PENDING:
                raise InvalidState(f"Batch #{batch_id} is {batch['status']} and cannot be "
                                   "rejected.")
            dbm.mark_batch_rejected(conn, batch_id, actor, reason, self._now())
            self._audit.log(actor=actor, role=role, action="PAYROLL_REJECTION",
                            result=RESULT_SUCCESS, record_id=f"batch:{batch_id}",
                            client_ip=client_ip, conn=conn,
                            description=f"payroll {batch['payroll_month']} rejected")
        return {"batch_id": batch_id, "payroll_month": batch["payroll_month"],
                "status": "REJECTED"}
