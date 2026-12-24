"""Employees, attendance, payroll calculation, approval, signatures, tampering."""
from __future__ import annotations

import unittest
from datetime import date, timedelta
from decimal import Decimal

from tests.base import FreshLabTestCase, LabTestCase
from tests.helpers import (DEMO_PASSWORDS, EMPLOYEE_USER, FINANCE_USER, HR_USER,
                           OTHER_EMPLOYEE_USER, OTHER_FINANCE_USER)
from client import verify_slip_signature
from payroll import compute_salary, month_range, working_days_in_month
from security import field_aad, generate_rsa_private_key

NEW_EMPLOYEE = dict(full_name="Test Person", department="Engineering", designation="Analyst",
                    join_date="2026-01-05", cnic="00000-7654321-0",
                    bank_account="PK00LABS0000000000000077", username="test.person")


def weekdays(month: str, count: int) -> list[str]:
    first, last = month_range(month)
    days, day = [], first
    while day <= last and len(days) < count:
        if day.weekday() < 5:
            days.append(day.isoformat())
        day += timedelta(days=1)
    return days


class CalculationTests(unittest.TestCase):
    RATE = Decimal("0.06")

    def test_formula_without_absence(self):
        result = compute_salary(Decimal("100000"), 22, 0, 0, self.RATE)
        self.assertEqual(result.absence_deduction, Decimal("0.00"))
        self.assertEqual(result.statutory_deduction, Decimal("6000.00"))
        self.assertEqual(result.net_salary, Decimal("94000.00"))

    def test_formula_with_absence(self):
        result = compute_salary(Decimal("100000"), 22, 2, 0, self.RATE)
        self.assertEqual(result.absence_deduction, Decimal("9090.91"))     # 100000/22*2
        self.assertEqual(result.statutory_deduction, Decimal("5454.55"))   # 90909.09*6%
        self.assertEqual(result.net_salary, Decimal("85454.54"))
        self.assertEqual(result.net_salary, result.gross_salary
                         - (result.absence_deduction + result.statutory_deduction))

    def test_paid_leave_is_not_deducted(self):
        result = compute_salary(Decimal("66000"), 22, 1, 3, self.RATE)
        self.assertEqual((result.days_present, result.days_absent, result.days_leave),
                         (18, 1, 3))
        self.assertEqual(result.absence_deduction, Decimal("3000.00"))

    def test_absence_is_capped_and_net_is_never_negative(self):
        result = compute_salary(Decimal("50000"), 20, 99, 5, self.RATE)
        self.assertEqual((result.days_present, result.days_absent, result.days_leave),
                         (0, 20, 0))
        self.assertEqual(result.net_salary, Decimal("0.00"))

    def test_invalid_inputs_are_refused(self):
        with self.assertRaises(ValueError):
            compute_salary(Decimal("50000"), 0, 0, 0, self.RATE)
        with self.assertRaises(ValueError):
            compute_salary(Decimal("-1"), 20, 0, 0, self.RATE)

    def test_working_days_are_monday_to_friday(self):
        self.assertEqual(working_days_in_month("2026-11"), 21)
        self.assertEqual(working_days_in_month("2026-12"), 23)
        self.assertEqual(working_days_in_month("2026-02"), 20)


class EmployeeManagementTests(FreshLabTestCase):
    def test_employee_creation(self):
        hr = self.lab.login(HR_USER)
        created = hr.request("add_employee", **NEW_EMPLOYEE, gross_salary="70000.00")
        self.assertEqual(created["employee_code"], f"EMP-{created['employee_id']:04d}")
        record = hr.request("get_employee", employee_id=created["employee_id"])
        self.assertEqual(record["cnic"], NEW_EMPLOYEE["cnic"])
        self.assertEqual(record["bank_account"], NEW_EMPLOYEE["bank_account"])
        self.assertEqual(record["role"], "EMPLOYEE")
        self.assertIsNone(record["gross_salary"])              # needs Finance approval first
        row = self.lab.sql("SELECT cnic_enc, bank_account_enc FROM employees "
                           "WHERE employee_id = ?", (created["employee_id"],))[0]
        self.assertTrue(row["cnic_enc"].startswith("gcm1:"))
        self.assertNotIn("7654321", row["cnic_enc"])
        self.assertEqual(len(self.lab.audit_actions("EMPLOYEE_CREATED", "SUCCESS")), 1)

    def test_employee_ids_are_unique(self):
        hr = self.lab.login(HR_USER)
        first = hr.request("add_employee", **NEW_EMPLOYEE)
        second = hr.request("add_employee", **{**NEW_EMPLOYEE, "username": "second.person"})
        self.assertNotEqual(first["employee_id"], second["employee_id"])
        self.assertNotEqual(first["employee_code"], second["employee_code"])
        self.assertRefused("VALIDATION_ERROR", hr.request, "add_employee", **NEW_EMPLOYEE)

    def test_invalid_employee_data_is_rejected(self):
        hr = self.lab.login(HR_USER)
        for field, value in (("cnic", "12345"), ("bank_account", "has spaces"),
                             ("full_name", "Robert'); DROP TABLE employees;--"),
                             ("join_date", "05/01/2026"), ("username", "X"),
                             ("email", "not-an-email")):
            with self.subTest(field=field):
                self.assertRefused("VALIDATION_ERROR", hr.request, "add_employee",
                                   **{**NEW_EMPLOYEE, field: value})
        self.assertEqual(self.lab.sql("SELECT COUNT(*) FROM employees")[0][0], 10)

    def test_new_employee_must_change_temporary_password(self):
        hr = self.lab.login(HR_USER)
        created = hr.request("add_employee", **NEW_EMPLOYEE)
        client = self.lab.connect()
        result = client.login("test.person", created["temporary_password"])
        self.assertTrue(result["must_change_password"])
        self.assertRefused("PASSWORD_CHANGE_REQUIRED", client.request, "my_profile")
        client.request("change_password", old_password=created["temporary_password"],
                       new_password="Chosen#Pass2026")
        self.assertEqual(client.request("my_profile")["full_name"], "Test Person")

    def test_update_employee_reencrypts_and_audits(self):
        hr = self.lab.login(HR_USER)
        hr.request("update_employee", employee_id=1, designation="Senior Engineer",
                   bank_account="PK00LABS0000000000009999")
        record = hr.request("get_employee", employee_id=1)
        self.assertEqual(record["designation"], "Senior Engineer")
        self.assertEqual(record["bank_account"], "PK00LABS0000000000009999")
        entry = self.lab.audit_actions("EMPLOYEE_MODIFIED")[0]
        self.assertIn("bank_account", entry["description"])
        self.assertNotIn("9999", entry["description"])         # values are never logged
        self.assertRefused("VALIDATION_ERROR", hr.request, "update_employee", employee_id=1)
        self.assertRefused("NOT_FOUND", hr.request, "update_employee", employee_id=999,
                           department="Nowhere")

    def test_salary_change_takes_effect_only_after_finance_approval(self):
        hr, finance = self.lab.login(HR_USER), self.lab.login(FINANCE_USER)
        change = hr.request("propose_salary_change", employee_id=1, new_gross="200000.00",
                            reason="Promotion")
        self.assertEqual(hr.request("get_employee", employee_id=1)["gross_salary"],
                         "185000.00")
        self.assertRefused("INVALID_STATE", hr.request, "propose_salary_change",
                           employee_id=1, new_gross="210000.00", reason="Second request")
        finance.request("decide_salary_change", change_id=change["change_id"],
                        decision="APPROVE", note="ok")
        self.assertEqual(hr.request("get_employee", employee_id=1)["gross_salary"],
                         "200000.00")
        listed = {c["change_id"]: c for c in hr.request("list_salary_changes")["changes"]}
        self.assertEqual(listed[change["change_id"]]["old_gross"], "185000.00")
        self.assertEqual(listed[change["change_id"]]["new_gross"], "200000.00")
        self.assertEqual(listed[change["change_id"]]["decided_by"], FINANCE_USER)
        self.assertRefused("INVALID_STATE", finance.request, "decide_salary_change",
                           change_id=change["change_id"], decision="REJECT")

    def test_rejected_salary_change_changes_nothing(self):
        hr, finance = self.lab.login(HR_USER), self.lab.login(FINANCE_USER)
        change = hr.request("propose_salary_change", employee_id=2, new_gross="900000.00",
                            reason="Unjustified")
        finance.request("decide_salary_change", change_id=change["change_id"],
                        decision="REJECT")
        self.assertEqual(hr.request("get_employee", employee_id=2)["gross_salary"],
                         "120000.00")

    def test_invalid_salary_amounts_are_rejected(self):
        hr = self.lab.login(HR_USER)
        for amount in ("-5", "0", "abc", "100.123", "99999999999", True, None, 12.5):
            with self.subTest(amount=amount):
                self.assertRefused("VALIDATION_ERROR", hr.request, "propose_salary_change",
                                   employee_id=1, new_gross=amount, reason="test value")


class AttendanceTests(FreshLabTestCase):
    def test_attendance_recording_and_summary(self):
        hr = self.lab.login(HR_USER)
        hr.request("add_employee", **NEW_EMPLOYEE)
        employee_id = self.lab.employee_id("test.person")
        days = weekdays(self.lab.free_month, 5)
        for day, status in zip(days, ("PRESENT", "ABSENT", "ABSENT", "LEAVE", "PRESENT")):
            hr.request("record_attendance", employee_id=employee_id, date=day, status=status)
        view = hr.request("view_attendance", employee_id=employee_id,
                          month=self.lab.free_month)
        self.assertEqual(view["summary"], {"present": 2, "absent": 2, "leave": 1})
        self.assertEqual(len(view["records"]), 5)
        # Correcting a mark updates it instead of adding a second one.
        result = hr.request("record_attendance", employee_id=employee_id, date=days[1],
                            status="PRESENT")
        self.assertEqual(result["previous_status"], "ABSENT")
        view = hr.request("view_attendance", employee_id=employee_id,
                          month=self.lab.free_month)
        self.assertEqual(view["summary"], {"present": 3, "absent": 1, "leave": 1})
        self.assertGreaterEqual(len(self.lab.audit_actions("ATTENDANCE_RECORDED")), 6)

    def test_invalid_attendance_is_rejected(self):
        hr = self.lab.login(HR_USER)
        future = (date.today() + timedelta(days=30)).isoformat()
        first, _last = month_range(self.lab.free_month)
        weekend = first
        while weekend.weekday() < 5:
            weekend += timedelta(days=1)
        self.assertRefused("VALIDATION_ERROR", hr.request, "record_attendance",
                           employee_id=1, date=future, status="PRESENT")
        self.assertRefused("VALIDATION_ERROR", hr.request, "record_attendance",
                           employee_id=1, date=weekend.isoformat(), status="PRESENT")
        self.assertRefused("VALIDATION_ERROR", hr.request, "record_attendance",
                           employee_id=1, date=weekdays(self.lab.free_month, 1)[0],
                           status="HOLIDAY")
        self.assertRefused("NOT_FOUND", hr.request, "record_attendance", employee_id=999,
                           date=weekdays(self.lab.free_month, 1)[0], status="PRESENT")

    def test_employee_sees_only_own_attendance(self):
        own = self.lab.login(EMPLOYEE_USER).request("my_attendance",
                                                    month=self.lab.signed_month)
        self.assertEqual(own["employee_name"], "Ayesha Khan")
        self.assertGreater(len(own["records"]), 15)

    def test_attendance_is_frozen_after_payroll_approval(self):
        hr = self.lab.login(HR_USER)
        self.assertRefused("INVALID_STATE", hr.request, "record_attendance", employee_id=1,
                           date=weekdays(self.lab.signed_month, 1)[0], status="ABSENT")

    def test_absences_flow_into_the_payroll_calculation(self):
        hr = self.lab.login(HR_USER)
        month = self.lab.free_month
        employee_id = self.lab.employee_id(EMPLOYEE_USER)
        self.lab.sql("DELETE FROM attendance WHERE employee_id = ? AND work_date LIKE ?",
                     (employee_id, month + "%"))
        for day in weekdays(month, 3):
            hr.request("record_attendance", employee_id=employee_id, date=day, status="ABSENT")
        batch_id = hr.request("prepare_payroll", month=month)["batch_id"]
        record = next(r for r in hr.request("get_batch", batch_id=batch_id)["records"]
                      if r["employee_code"] == "EMP-0001")
        expected = compute_salary(Decimal("185000.00"), working_days_in_month(month), 3, 0,
                                  self.lab.settings.statutory_rate)
        self.assertEqual(record["days_absent"], 3)
        self.assertEqual(Decimal(record["absence_deduction"]), expected.absence_deduction)
        self.assertEqual(Decimal(record["statutory_deduction"]), expected.statutory_deduction)
        self.assertEqual(Decimal(record["net_salary"]), expected.net_salary)
        self.assertEqual(Decimal(record["net_salary"]),
                         Decimal(record["gross_salary"]) - (Decimal(record["absence_deduction"])
                                                           + Decimal(record["statutory_deduction"])))


class PayrollBatchTests(FreshLabTestCase):
    def test_batch_starts_pending_and_covers_every_eligible_employee(self):
        hr = self.lab.login(HR_USER)
        result = hr.request("prepare_payroll", month=self.lab.free_month)
        self.assertEqual(result["status"], "PENDING_FINANCE_APPROVAL")
        self.assertEqual(result["employee_count"], 10)
        details = hr.request("get_batch", batch_id=result["batch_id"])
        self.assertTrue(details["integrity_ok"])
        self.assertIsNone(details["batch_signature_valid"])
        self.assertEqual(Decimal(details["total_net"]),
                         sum(Decimal(r["net_salary"]) for r in details["records"]))
        self.assertEqual(len(self.lab.audit_actions("PAYROLL_GENERATION", "SUCCESS")), 2)

    def test_duplicate_payroll_generation_is_prevented(self):
        hr = self.lab.login(HR_USER)
        hr.request("prepare_payroll", month=self.lab.free_month)
        self.assertRefused("DUPLICATE_PAYROLL", hr.request, "prepare_payroll",
                           month=self.lab.free_month)
        self.assertRefused("DUPLICATE_PAYROLL", self.lab.login("usman.hr").request,
                           "prepare_payroll", month=self.lab.free_month)
        self.assertRefused("DUPLICATE_PAYROLL", hr.request, "prepare_payroll",
                           month=self.lab.signed_month)          # already approved
        count = self.lab.sql("SELECT COUNT(*) FROM payroll_batches WHERE payroll_month = ?",
                             (self.lab.free_month,))[0][0]
        self.assertEqual(count, 1)
        self.assertEqual(len(self.lab.audit_actions("PAYROLL_GENERATION", "FAILED")), 3)

    def test_future_and_malformed_months_are_refused(self):
        hr = self.lab.login(HR_USER)
        for month in ("2099-01", "2026-13", "2026-1", "November", None, 202611):
            with self.subTest(month=month):
                self.assertRefused("VALIDATION_ERROR", hr.request, "prepare_payroll",
                                   month=month)

    def test_employees_without_approved_salary_are_skipped(self):
        hr = self.lab.login(HR_USER)
        hr.request("add_employee", **NEW_EMPLOYEE, gross_salary="70000.00")   # still pending
        result = hr.request("prepare_payroll", month=self.lab.free_month)
        self.assertEqual(result["employee_count"], 10)
        self.assertEqual(result["skipped"], ["EMP-0011"])

    def test_finance_approval_workflow(self):
        hr, finance = self.lab.login(HR_USER), self.lab.login(FINANCE_USER)
        employee = self.lab.login(EMPLOYEE_USER)
        month = self.lab.free_month
        batch_id = hr.request("prepare_payroll", month=month)["batch_id"]
        pending = employee.request("my_slip", month=month)
        self.assertEqual(pending["slip"]["approval_status"], "PENDING_FINANCE_APPROVAL")
        self.assertIsNone(pending["signature"])

        # Password + OTP at login is not enough: approval needs its own step-up.
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "approve_payroll",
                           batch_id=batch_id)
        self.lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id + 1}")
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "approve_payroll",
                           batch_id=batch_id)                     # grant was for another batch
        self.lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        approval = finance.request("approve_payroll", batch_id=batch_id)
        self.assertEqual(approval["status"], "APPROVED")
        self.assertEqual(approval["approved_by"], FINANCE_USER)
        self.assertEqual(approval["slips_signed"], 10)
        self.assertEqual(approval["signature_algorithm"], "RSA-PSS-SHA256")

        approved = employee.request("my_slip", month=month)
        self.assertEqual(approved["slip"]["approval_status"], "APPROVED")
        self.assertEqual(approved["slip"]["approved_by"], FINANCE_USER)
        self.assertTrue(approved["signature"])
        # An approved batch is final.
        self.lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        self.assertRefused("INVALID_STATE", finance.request, "approve_payroll",
                           batch_id=batch_id)
        self.assertRefused("INVALID_STATE", finance.request, "reject_payroll",
                           batch_id=batch_id, reason="too late to reject")
        for action in ("PAYROLL_APPROVAL", "DIGITAL_SIGNATURE"):
            self.assertTrue([e for e in self.lab.audit_actions(action, "SUCCESS")
                             if e["record_id"] == f"batch:{batch_id}"])

    def test_rejected_batch_can_be_prepared_again(self):
        hr, finance = self.lab.login(HR_USER), self.lab.login(FINANCE_USER)
        month = self.lab.free_month
        first = hr.request("prepare_payroll", month=month)["batch_id"]
        finance.request("reject_payroll", batch_id=first, reason="attendance is incomplete")
        second = hr.request("prepare_payroll", month=month)["batch_id"]
        self.assertNotEqual(first, second)
        statuses = {b["batch_id"]: b["status"] for b in hr.request("list_batches")["batches"]}
        self.assertEqual(statuses[first], "REJECTED")
        self.assertEqual(statuses[second], "PENDING_FINANCE_APPROVAL")
        slip = self.lab.login(EMPLOYEE_USER).request("my_slip", month=month)
        self.assertEqual(slip["slip"]["batch_id"], second)


class SignatureTests(LabTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.batch_id = cls.lab.prepare_and_approve(cls.lab.free_month)
        cls.slip = cls.lab.login(EMPLOYEE_USER).request("my_slip", month=cls.lab.free_month)
        cls.public_key = cls.lab.ctx.keystore.signing_public_key

    def test_signature_is_generated_for_every_slip_and_the_batch(self):
        rows = self.lab.sql("SELECT slip_signature, signed_at FROM salary_records "
                            "WHERE batch_id = ?", (self.batch_id,))
        self.assertEqual(len(rows), 10)
        signatures = {row["slip_signature"] for row in rows}
        self.assertEqual(len(signatures), 10)
        self.assertNotIn(None, signatures)
        batch = self.lab.sql("SELECT batch_signature, signature_algorithm FROM payroll_batches "
                             "WHERE batch_id = ?", (self.batch_id,))[0]
        self.assertTrue(batch["batch_signature"])
        self.assertEqual(batch["signature_algorithm"], "RSA-PSS-SHA256")

    def test_employee_verifies_signature_with_the_public_key(self):
        self.assertTrue(verify_slip_signature(self.public_key, self.slip))
        client = self.lab.login(EMPLOYEE_USER)
        self.assertTrue(client.verify_slip(self.slip))            # pinned key from keys/public
        served = client.request("get_signing_public_key")
        self.assertEqual(served["fingerprint"], self.slip["signing_key_fingerprint"])
        self.assertIn("BEGIN PUBLIC KEY", served["public_key_pem"])
        self.assertNotIn("PRIVATE", served["public_key_pem"])

    def test_modified_slip_fails_verification(self):
        slip = self.slip["slip"]
        for field, value in (("net_salary", "999999.00"), ("gross_salary", "1.00"),
                             ("days_absent", slip["days_absent"] + 1),
                             ("employee_name", "Someone Else"), ("payroll_month", "2020-01"),
                             ("approved_by", "intruder"), ("approval_status", "PAID")):
            with self.subTest(field=field):
                forged = {**self.slip, "slip": {**slip, field: value}}
                self.assertFalse(verify_slip_signature(self.public_key, forged))

    def test_invalid_signatures_are_detected(self):
        other = self.lab.login(OTHER_EMPLOYEE_USER).request("my_slip",
                                                            month=self.lab.free_month)
        signature = self.slip["signature"]
        flipped = signature[:20] + ("A" if signature[20] != "A" else "B") + signature[21:]
        for bad in (other["signature"], flipped, "", None, "AAAA", signature[:-4]):
            with self.subTest(signature=str(bad)[:12]):
                self.assertFalse(verify_slip_signature(self.public_key,
                                                       {**self.slip, "signature": bad}))
        attacker = generate_rsa_private_key(2048).public_key()
        self.assertFalse(verify_slip_signature(attacker, self.slip))

    def test_finance_verification_of_the_whole_batch(self):
        report = self.lab.login(FINANCE_USER).request("verify_batch", batch_id=self.batch_id)
        self.assertTrue(report["integrity_ok"])
        self.assertTrue(report["batch_signature_valid"])
        self.assertEqual(report["records_checked"], 10)
        self.assertEqual(report["tampered_records"], [])

    def test_private_keys_are_not_reachable_through_the_protocol(self):
        client = self.lab.login(FINANCE_USER)
        import json
        replies = json.dumps([client.request("get_signing_public_key"),
                              client.request("whoami"),
                              client.request("get_batch", batch_id=self.batch_id)])
        self.assertNotIn("PRIVATE KEY", replies)


class TamperingTests(FreshLabTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.month = self.lab.free_month
        self.hr = self.lab.login(HR_USER)
        self.batch_id = self.hr.request("prepare_payroll", month=self.month)["batch_id"]
        self.employee = self.lab.login(EMPLOYEE_USER)
        self.employee_id = self.lab.employee_id(EMPLOYEE_USER)
        self.where = (self.batch_id, self.employee_id)

    def _update(self, assignment: str, *values) -> None:
        self.lab.sql(f"UPDATE salary_records SET {assignment} "
                     "WHERE batch_id = ? AND employee_id = ?", (*values, *self.where))

    def _assert_tampering_detected(self) -> None:
        error = self.assertRefused("INTEGRITY_VIOLATION", self.employee.request, "my_slip",
                                   month=self.month)
        self.assertIn("TAMPERING DETECTED", error.message)

    def test_untouched_record_passes_hmac_verification(self):
        reply = self.employee.request("my_slip", month=self.month)
        self.assertIn("HMAC-SHA256 verified", reply["integrity_check"])
        row = self.lab.sql("SELECT record_hmac FROM salary_records WHERE batch_id = ? "
                           "AND employee_id = ?", self.where)[0]
        self.assertRegex(row["record_hmac"], r"^[0-9a-f]{64}$")

    def test_direct_edit_of_attendance_is_detected(self):
        self._update("days_absent = days_absent + 5")
        self._assert_tampering_detected()

    def test_direct_edit_of_salary_ciphertext_is_detected(self):
        self._update("net_salary_enc = ?", "999999.00")
        self._assert_tampering_detected()

    def test_swapping_ciphertext_between_rows_is_detected(self):
        donor = self.lab.sql("SELECT net_salary_enc FROM salary_records WHERE batch_id = ? "
                             "AND employee_id = ?",
                             (self.batch_id, self.lab.employee_id(FINANCE_USER)))[0][0]
        self._update("net_salary_enc = ?", donor)
        self._assert_tampering_detected()

    def test_forgery_with_the_data_key_is_detected_by_the_hmac(self):
        """Someone who holds the AES key but not the HMAC key still fails."""
        forged = self.lab.ctx.keystore.encrypt_field(
            "999999.00", field_aad("salary_records", "net_salary", *self.where))
        self._update("net_salary_enc = ?", forged)
        error = self.assertRefused("INTEGRITY_VIOLATION", self.employee.request, "my_slip",
                                   month=self.month)
        self.assertIn("HMAC-SHA256", error.message)

    def test_replacing_the_hmac_value_does_not_help(self):
        other = self.lab.sql("SELECT record_hmac FROM salary_records WHERE batch_id = ? "
                             "AND employee_id <> ? LIMIT 1", self.where)[0][0]
        self._update("days_absent = days_absent + 1, record_hmac = ?", other)
        self._assert_tampering_detected()

    def test_tampering_is_audited_and_other_records_stay_readable(self):
        self._update("days_absent = days_absent + 5")
        self._assert_tampering_detected()
        failures = self.lab.audit_actions("INTEGRITY_FAILURE", "FAILED")
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["actor"], EMPLOYEE_USER)
        other = self.lab.login(OTHER_EMPLOYEE_USER).request("my_slip", month=self.month)
        self.assertEqual(other["slip"]["employee_name"], "Bilal Ahmed")
        details = self.hr.request("get_batch", batch_id=self.batch_id)
        self.assertFalse(details["integrity_ok"])
        flags = {r["employee_code"]: r["integrity"] for r in details["records"]}
        self.assertEqual(flags["EMP-0001"], "TAMPERED")
        self.assertEqual(flags["EMP-0002"], "OK")
        tampered = next(r for r in details["records"] if r["employee_code"] == "EMP-0001")
        self.assertNotIn("net_salary", tampered)                # value is withheld

    def test_finance_cannot_approve_a_tampered_batch(self):
        self._update("days_absent = days_absent + 5")
        finance = self.lab.login(FINANCE_USER)
        self.lab.step_up(finance, FINANCE_USER, f"approve_payroll:{self.batch_id}")
        self.assertRefused("INTEGRITY_VIOLATION", finance.request, "approve_payroll",
                           batch_id=self.batch_id)
        row = self.lab.sql("SELECT status, batch_signature FROM payroll_batches "
                           "WHERE batch_id = ?", (self.batch_id,))[0]
        self.assertEqual(row["status"], "PENDING_FINANCE_APPROVAL")
        self.assertIsNone(row["batch_signature"])
        signed = self.lab.sql("SELECT COUNT(*) FROM salary_records WHERE batch_id = ? "
                              "AND slip_signature IS NOT NULL", (self.batch_id,))[0][0]
        self.assertEqual(signed, 0)                              # nothing was half-signed

    def test_deleting_a_record_is_detected(self):
        self.lab.sql("DELETE FROM salary_records WHERE batch_id = ? AND employee_id = ?",
                     self.where)
        finance = self.lab.login(FINANCE_USER)
        self.assertFalse(finance.request("verify_batch", batch_id=self.batch_id)
                         ["integrity_ok"])
        self.lab.step_up(finance, FINANCE_USER, f"approve_payroll:{self.batch_id}")
        self.assertRefused("INTEGRITY_VIOLATION", finance.request, "approve_payroll",
                           batch_id=self.batch_id)

    def test_forging_the_approval_status_is_detected(self):
        self.lab.sql("UPDATE payroll_batches SET status = 'APPROVED', approved_by = ?, "
                     "approved_at = '2026-01-01T00:00:00+00:00' WHERE batch_id = ?",
                     (FINANCE_USER, self.batch_id))
        error = self.assertRefused("INTEGRITY_VIOLATION", self.employee.request, "my_slip",
                                   month=self.month)
        self.assertIn("signature", error.message)

    def test_edit_after_approval_is_detected(self):
        finance = self.lab.login(OTHER_FINANCE_USER)
        self.lab.step_up(finance, OTHER_FINANCE_USER, f"approve_payroll:{self.batch_id}")
        finance.request("approve_payroll", batch_id=self.batch_id)
        self.assertTrue(self.employee.verify_slip(
            self.employee.request("my_slip", month=self.month)))
        self._update("days_absent = days_absent + 1")
        self._assert_tampering_detected()
        report = finance.request("verify_batch", batch_id=self.batch_id)
        self.assertFalse(report["integrity_ok"])
        self.assertEqual(report["tampered_records"], ["EMP-0001"])
        self.assertFalse(report["batch_signature_valid"])

    def test_tampered_gross_salary_structure_is_detected(self):
        self.lab.sql("UPDATE salary_structures SET gross_salary_enc = "
                     "(SELECT gross_salary_enc FROM salary_structures WHERE employee_id = 9) "
                     "WHERE employee_id = 1")
        self.assertRefused("INTEGRITY_VIOLATION", self.employee.request, "my_profile")
        self.assertRefused("INTEGRITY_VIOLATION", self.hr.request, "get_employee",
                           employee_id=1)

    def test_tampered_identity_field_is_detected(self):
        self.lab.sql("UPDATE employees SET bank_account_enc = "
                     "(SELECT bank_account_enc FROM employees WHERE employee_id = 2) "
                     "WHERE employee_id = 1")
        self.assertRefused("INTEGRITY_VIOLATION", self.hr.request, "get_employee",
                           employee_id=1)


if __name__ == "__main__":
    unittest.main()
