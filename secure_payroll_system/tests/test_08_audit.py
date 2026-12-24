"""Audit logging: coverage, content, secrecy and tamper evidence."""
from __future__ import annotations

import json
import unittest

from tests.base import FreshLabTestCase
from tests.helpers import (DEMO_PASSWORDS, EMPLOYEE_USER, FINANCE_USER, HR_USER,
                           OTHER_EMPLOYEE_USER, ServerError)
from tests.test_05_payroll import NEW_EMPLOYEE, weekdays


class AuditCoverageTests(FreshLabTestCase):
    def _run_typical_month(self) -> dict:
        """Exercise every audited operation once and return useful values."""
        lab = self.lab
        month = lab.free_month
        # authentication events
        for _ in range(3):
            with self.assertRaises(ServerError):
                lab.connect().login(OTHER_EMPLOYEE_USER, "wrong-password")
        hr = lab.connect()
        hr.login(HR_USER, DEMO_PASSWORDS["HR"])
        hr_otp = lab.inbox.latest(HR_USER)
        with self.assertRaises(ServerError):
            hr.verify_otp(lab.inbox.wrong(hr_otp))
        hr.verify_otp(hr_otp)
        employee = lab.login(EMPLOYEE_USER)
        finance = lab.login(FINANCE_USER)
        # HR work
        created = hr.request("add_employee", **NEW_EMPLOYEE, gross_salary="70000.00")
        hr.request("update_employee", employee_id=1, designation="Lead Engineer")
        hr.request("record_attendance", employee_id=1, date=weekdays(month, 1)[0],
                   status="ABSENT")
        change = hr.request("propose_salary_change", employee_id=2, new_gross="130000.00",
                            reason="Annual increment")
        batch_id = hr.request("prepare_payroll", month=month)["batch_id"]
        # denied operations
        for client, action in ((employee, "view_audit_log"), (hr, "approve_payroll")):
            with self.assertRaises(ServerError):
                client.request(action, batch_id=batch_id)
        # Finance work
        finance.request("decide_salary_change", change_id=change["change_id"],
                        decision="APPROVE")
        lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        finance.request("approve_payroll", batch_id=batch_id)
        lab.step_up(finance, FINANCE_USER, f"change_role:{OTHER_EMPLOYEE_USER}:HR")
        finance.request("change_role", username=OTHER_EMPLOYEE_USER, new_role="HR")
        # tampering
        lab.sql("UPDATE salary_records SET days_absent = days_absent + 3 "
                "WHERE batch_id = ? AND employee_id = 1", (batch_id,))
        with self.assertRaises(ServerError):
            employee.request("my_slip", month=month)
        employee.request("logout")
        return {"hr_otp": hr_otp, "batch_id": batch_id, "finance": finance,
                "temporary_password": created["temporary_password"],
                "finance_otp": lab.inbox.latest(FINANCE_USER)}

    def test_every_required_event_type_is_logged(self):
        self._run_typical_month()
        entries = self.lab.audit_actions()
        seen = {(e["action"], e["result"]) for e in entries}
        required = [
            ("LOGIN", "SUCCESS"), ("LOGIN", "FAILED"), ("LOGIN", "DENIED"),
            ("LOGIN_MFA", "SUCCESS"), ("OTP_VERIFICATION", "SUCCESS"),
            ("OTP_VERIFICATION", "FAILED"), ("ACCOUNT_LOCKED", "DENIED"),
            ("EMPLOYEE_CREATED", "SUCCESS"), ("EMPLOYEE_MODIFIED", "SUCCESS"),
            ("SALARY_CHANGE_REQUESTED", "SUCCESS"), ("SALARY_CHANGE_DECISION", "SUCCESS"),
            ("ATTENDANCE_RECORDED", "SUCCESS"), ("PAYROLL_GENERATION", "SUCCESS"),
            ("PAYROLL_APPROVAL", "SUCCESS"), ("DIGITAL_SIGNATURE", "SUCCESS"),
            ("ROLE_CHANGE", "SUCCESS"), ("ACCESS_DENIED", "DENIED"),
            ("INTEGRITY_FAILURE", "FAILED"), ("STEP_UP", "SUCCESS"), ("LOGOUT", "SUCCESS"),
        ]
        # A login attempt while the account is locked produces LOGIN/DENIED.
        with self.assertRaises(ServerError):
            self.lab.connect().login(OTHER_EMPLOYEE_USER, DEMO_PASSWORDS["EMPLOYEE"])
        seen = {(e["action"], e["result"]) for e in self.lab.audit_actions()}
        for item in required:
            with self.subTest(event=item):
                self.assertIn(item, seen)

    def test_entries_carry_all_required_fields(self):
        values = self._run_typical_month()
        for entry in self.lab.audit_actions():
            for field in ("audit_id", "timestamp", "actor", "action", "result", "description"):
                self.assertIn(field, entry)
            self.assertIn(entry["result"], ("SUCCESS", "FAILED", "DENIED"))
            self.assertRegex(entry["timestamp"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
        approval = self.lab.audit_actions("PAYROLL_APPROVAL", "SUCCESS")[0]
        self.assertEqual(approval["actor"], FINANCE_USER)
        self.assertEqual(approval["role"], "FINANCE")
        self.assertEqual(approval["record_id"], f"batch:{values['batch_id']}")
        self.assertEqual(approval["client_ip"], "127.0.0.1")
        denied = [e for e in self.lab.audit_actions("ACCESS_DENIED", "DENIED")
                  if e["actor"] == HR_USER][0]
        self.assertEqual(denied["role"], "HR")
        self.assertEqual(denied["record_id"], "approve_payroll")

    def test_audit_log_contains_no_secrets(self):
        values = self._run_typical_month()
        hr = self.lab.login(HR_USER)
        record = hr.request("get_employee", employee_id=1)
        text = json.dumps(self.lab.audit_actions())
        raw_rows = json.dumps([list(row) for row in self.lab.sql("SELECT * FROM audit_log")])
        log_file = self.lab.settings.logs_dir / "server.log"
        logged = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
        secrets = [*DEMO_PASSWORDS.values(), "wrong-password", values["hr_otp"],
                   values["finance_otp"], values["temporary_password"], record["cnic"],
                   record["bank_account"], record["gross_salary"], "130000.00",
                   NEW_EMPLOYEE["cnic"], NEW_EMPLOYEE["bank_account"], "PRIVATE KEY"]
        for secret in secrets:
            for haystack in (text, raw_rows, logged):
                self.assertNotIn(secret, haystack)

    def test_finance_can_read_and_filter_the_log_others_cannot(self):
        values = self._run_typical_month()
        finance = values["finance"]
        everything = finance.request("view_audit_log", limit=500)["entries"]
        self.assertGreater(len(everything), 25)
        denied = finance.request("view_audit_log", result="DENIED", limit=500)["entries"]
        self.assertTrue(denied)
        self.assertTrue(all(e["result"] == "DENIED" for e in denied))
        by_actor = finance.request("view_audit_log", actor=HR_USER, limit=500)["entries"]
        self.assertTrue(all(e["actor"] == HR_USER for e in by_actor))
        self.assertRefused("ACCESS_DENIED", self.lab.login(HR_USER).request, "view_audit_log")
        self.assertRefused("VALIDATION_ERROR", finance.request, "view_audit_log", limit=100000)


class AuditIntegrityTests(FreshLabTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.finance = self.lab.login(FINANCE_USER)
        self.lab.login(EMPLOYEE_USER).request("my_profile")

    def test_untouched_chain_verifies(self):
        report = self.finance.request("verify_audit_chain")
        self.assertTrue(report["valid"])
        self.assertEqual(report["entries_checked"],
                         self.lab.sql("SELECT COUNT(*) FROM audit_log")[0][0])

    def test_edited_entry_is_detected(self):
        self.lab.sql("UPDATE audit_log SET actor = 'nobody' WHERE audit_id = 3")
        report = self.finance.request("verify_audit_chain")
        self.assertFalse(report["valid"])
        self.assertEqual(report["first_invalid_audit_id"], 3)
        self.assertTrue(self.lab.audit_actions("INTEGRITY_FAILURE"))

    def test_deleted_entry_is_detected(self):
        self.lab.sql("DELETE FROM audit_log WHERE audit_id = 2")
        report = self.finance.request("verify_audit_chain")
        self.assertFalse(report["valid"])
        self.assertEqual(report["first_invalid_audit_id"], 3)

    def test_forged_entry_is_detected(self):
        self.lab.sql("INSERT INTO audit_log(timestamp, actor, role, action, result, "
                     "description, prev_hmac, entry_hmac) SELECT timestamp, 'omar.fin', "
                     "'FINANCE', 'PAYROLL_APPROVAL', 'SUCCESS', 'forged', entry_hmac, "
                     "entry_hmac FROM audit_log ORDER BY audit_id DESC LIMIT 1")
        self.assertFalse(self.finance.request("verify_audit_chain")["valid"])

    def test_control_characters_cannot_forge_log_lines(self):
        client = self.lab.connect()
        with self.assertRaises(ServerError):
            client.request("fake\naction\r\nINJECTED LINE")
        entry = self.lab.audit_actions("ACCESS_DENIED")[0]
        self.assertNotIn("\n", entry["description"])
        self.assertNotIn("\r", entry["description"])


if __name__ == "__main__":
    unittest.main()
