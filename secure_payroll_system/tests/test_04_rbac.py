"""Role-based access control: every restriction is enforced by the server."""
from __future__ import annotations

import unittest

from tests.base import FreshLabTestCase, LabTestCase
from tests.helpers import (DEMO_PASSWORDS, EMPLOYEE_USER, FINANCE_USER, HR_USER,
                           OTHER_EMPLOYEE_USER, OTHER_FINANCE_USER)
import handlers
import rbac
from config import ROLE_EMPLOYEE, ROLE_FINANCE, ROLE_HR


class MatrixTests(LabTestCase):
    """Send every action as every role, with hand-built requests (no menus)."""

    def _forbidden_actions(self, role: str) -> list[str]:
        return [name for name, perm in rbac.PERMISSIONS.items() if role not in perm.roles]

    def _assert_role_is_confined(self, username: str, role: str) -> None:
        client = self.lab.login(username)
        forbidden = self._forbidden_actions(role)
        self.assertTrue(forbidden)
        for name in forbidden:
            with self.subTest(role=role, action=name):
                self.assertRefused("ACCESS_DENIED", client.request, name)
        # And the role's own actions get past authorisation (they may then
        # fail validation or need a step-up, but never ACCESS_DENIED).
        for name in rbac.actions_for(role):
            with self.subTest(role=role, allowed=name):
                try:
                    client.request(name)
                except Exception as exc:
                    self.assertNotEqual(getattr(exc, "code", ""), "ACCESS_DENIED")

    def test_employee_restrictions(self):
        self._assert_role_is_confined(EMPLOYEE_USER, ROLE_EMPLOYEE)

    def test_hr_restrictions(self):
        self._assert_role_is_confined(HR_USER, ROLE_HR)

    def test_finance_restrictions(self):
        self._assert_role_is_confined(FINANCE_USER, ROLE_FINANCE)

    def test_employee_cannot_use_any_hr_or_finance_operation(self):
        forbidden = set(self._forbidden_actions(ROLE_EMPLOYEE))
        for required in ("list_employees", "get_employee", "add_employee", "update_employee",
                         "record_attendance", "propose_salary_change", "prepare_payroll",
                         "approve_payroll", "view_audit_log", "change_role", "list_users"):
            self.assertIn(required, forbidden)

    def test_hr_cannot_approve_manage_roles_or_read_audit(self):
        forbidden = set(self._forbidden_actions(ROLE_HR))
        for required in ("approve_payroll", "reject_payroll", "decide_salary_change",
                         "change_role", "view_audit_log", "verify_audit_chain", "list_users",
                         "set_user_active", "unlock_account", "step_up_begin"):
            self.assertIn(required, forbidden)

    def test_finance_cannot_prepare_payroll_or_edit_hr_data(self):
        forbidden = set(self._forbidden_actions(ROLE_FINANCE))
        for required in ("prepare_payroll", "add_employee", "update_employee",
                         "record_attendance", "propose_salary_change", "get_employee",
                         "scheduler_trigger"):
            self.assertIn(required, forbidden)

    def test_matrix_and_handlers_are_consistent(self):
        self.assertEqual(set(rbac.PERMISSIONS), set(handlers.HANDLERS))
        for name, perm in rbac.PERMISSIONS.items():
            self.assertTrue(perm.roles, name)
            self.assertTrue(perm.roles <= {ROLE_EMPLOYEE, ROLE_HR, ROLE_FINANCE})

    def test_unauthenticated_connection_can_do_nothing(self):
        client = self.lab.connect()
        for name in rbac.PERMISSIONS:
            with self.subTest(action=name):
                self.assertRefused("NOT_AUTHENTICATED", client.request, name)

    def test_password_alone_is_not_enough_for_mfa_roles(self):
        client = self.lab.connect()
        client.login(HR_USER, DEMO_PASSWORDS["HR"])           # OTP not yet entered
        for name in ("list_employees", "prepare_payroll", "my_profile", "whoami"):
            self.assertRefused("NOT_AUTHENTICATED", client.request, name)

    def test_unknown_and_malformed_requests_are_rejected(self):
        client = self.lab.login(EMPLOYEE_USER)
        self.assertRefused("UNKNOWN_ACTION", client.request, "drop_database")
        self.assertRefused("UNKNOWN_ACTION", client.request, "__class__")
        client._channel.send({"id": 99, "action": 5, "params": {}})
        self.assertEqual(client._channel.recv()["error"]["code"], "VALIDATION_ERROR")
        client._channel.send({"id": 100, "action": "whoami", "params": "not-an-object"})
        self.assertEqual(client._channel.recv()["error"]["code"], "VALIDATION_ERROR")

    def test_denied_requests_are_audited(self):
        self.lab.login(EMPLOYEE_USER).request("my_profile")
        self.assertRefused("ACCESS_DENIED", self.lab.login("sara").request, "view_audit_log")
        entries = [e for e in self.lab.audit_actions("ACCESS_DENIED", "DENIED")
                   if e["actor"] == "sara"]
        self.assertTrue(entries)
        self.assertEqual(entries[0]["role"], ROLE_EMPLOYEE)
        self.assertEqual(entries[0]["record_id"], "view_audit_log")
        self.assertEqual(entries[0]["client_ip"], "127.0.0.1")


class ObjectLevelTests(LabTestCase):
    def test_employee_can_read_own_salary_slip(self):
        client = self.lab.login(EMPLOYEE_USER)
        months = [s["payroll_month"] for s in client.request("my_slips")["slips"]]
        self.assertIn(self.lab.signed_month, months)
        slip = client.request("my_slip", month=self.lab.signed_month)["slip"]
        self.assertEqual(slip["employee_id"], self.lab.employee_id(EMPLOYEE_USER))
        self.assertEqual(slip["employee_name"], "Ayesha Khan")

    def test_employee_cannot_read_another_employees_slip(self):
        client = self.lab.login(EMPLOYEE_USER)
        other = self.lab.employee_id(OTHER_EMPLOYEE_USER)
        self.assertRefused("ACCESS_DENIED", client.request, "my_slip",
                           month=self.lab.signed_month, employee_id=other)
        # No other request gives access to it either.
        self.assertRefused("ACCESS_DENIED", client.request, "get_employee", employee_id=other)
        self.assertRefused("ACCESS_DENIED", client.request, "get_batch", batch_id=1)
        self.assertRefused("ACCESS_DENIED", client.request, "view_attendance",
                           employee_id=other, month=self.lab.signed_month)

    def test_each_employee_sees_only_their_own_data(self):
        first = self.lab.login(EMPLOYEE_USER).request("my_slip", month=self.lab.signed_month)
        second = self.lab.login(OTHER_EMPLOYEE_USER).request("my_slip",
                                                             month=self.lab.signed_month)
        self.assertNotEqual(first["slip"]["employee_id"], second["slip"]["employee_id"])
        self.assertEqual(second["slip"]["employee_name"], "Bilal Ahmed")

    def test_profile_masks_identity_numbers(self):
        profile = self.lab.login(EMPLOYEE_USER).request("my_profile")
        self.assertTrue(profile["cnic_masked"].startswith("*"))
        self.assertNotIn("cnic", profile)
        self.assertNotIn("bank_account", profile)

    def test_employee_list_never_contains_identity_numbers(self):
        listing = self.lab.login(FINANCE_USER).request("list_employees")["employees"]
        for row in listing:
            self.assertNotIn("cnic", row)
            self.assertNotIn("bank_account", row)
            self.assertNotIn("gross_salary", row)


class SeparationOfDutiesTests(FreshLabTestCase):
    def test_hr_cannot_approve_the_batch_it_prepared(self):
        hr = self.lab.login(HR_USER)
        batch_id = hr.request("prepare_payroll", month=self.lab.free_month)["batch_id"]
        self.assertRefused("ACCESS_DENIED", hr.request, "approve_payroll", batch_id=batch_id)
        self.assertRefused("ACCESS_DENIED", hr.request, "step_up_begin",
                           password=DEMO_PASSWORDS["HR"],
                           purpose=f"approve_payroll:{batch_id}")
        status = self.lab.sql("SELECT status FROM payroll_batches WHERE batch_id = ?",
                              (batch_id,))[0][0]
        self.assertEqual(status, "PENDING_FINANCE_APPROVAL")

    def test_preparer_cannot_approve_even_after_becoming_finance(self):
        hr = self.lab.login(HR_USER)
        batch_id = hr.request("prepare_payroll", month=self.lab.free_month)["batch_id"]
        finance = self.lab.login(FINANCE_USER)
        self.lab.step_up(finance, FINANCE_USER, f"change_role:{HR_USER}:FINANCE")
        finance.request("change_role", username=HR_USER, new_role="FINANCE")
        promoted = self.lab.login(HR_USER)
        self.lab.step_up(promoted, HR_USER, f"approve_payroll:{batch_id}")
        self.assertRefused("ACCESS_DENIED", promoted.request, "approve_payroll",
                           batch_id=batch_id)
        # A different Finance user can approve it.
        self.lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        self.assertEqual(finance.request("approve_payroll", batch_id=batch_id)["status"],
                         "APPROVED")

    def test_hr_cannot_change_its_own_salary(self):
        hr = self.lab.login(HR_USER)
        self.assertRefused("ACCESS_DENIED", hr.request, "propose_salary_change",
                           employee_id=self.lab.employee_id(HR_USER), new_gross="500000.00",
                           reason="self increase")
        self.assertEqual(hr.request("my_profile")["gross_salary"], "160000.00")

    def test_finance_cannot_decide_a_change_to_its_own_salary(self):
        hr = self.lab.login(HR_USER)
        change_id = hr.request("propose_salary_change",
                               employee_id=self.lab.employee_id(FINANCE_USER),
                               new_gross="250000.00", reason="market adjustment")["change_id"]
        self.assertRefused("ACCESS_DENIED", self.lab.login(FINANCE_USER).request,
                           "decide_salary_change", change_id=change_id, decision="APPROVE")
        other = self.lab.login(OTHER_FINANCE_USER)
        self.assertEqual(other.request("decide_salary_change", change_id=change_id,
                                       decision="APPROVE")["status"], "APPROVED")


class RoleManagementTests(FreshLabTestCase):
    def test_role_change_needs_step_up_and_applies_immediately(self):
        finance = self.lab.login(FINANCE_USER)
        employee = self.lab.login(EMPLOYEE_USER)
        self.assertRefused("ACCESS_DENIED", employee.request, "list_employees")
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "change_role",
                           username=EMPLOYEE_USER, new_role="HR")
        self.lab.step_up(finance, FINANCE_USER, f"change_role:{EMPLOYEE_USER}:HR")
        result = finance.request("change_role", username=EMPLOYEE_USER, new_role="HR")
        self.assertEqual((result["old_role"], result["new_role"]), ("EMPLOYEE", "HR"))
        # The already-open password-only session gains nothing: HR needs MFA.
        self.assertRefused("MFA_REQUIRED", employee.request, "list_employees")
        promoted = self.lab.login(EMPLOYEE_USER)
        self.assertGreater(len(promoted.request("list_employees")["employees"]), 0)
        changes = self.lab.audit_actions("ROLE_CHANGE", "SUCCESS")
        self.assertEqual(changes[0]["record_id"], f"user:{EMPLOYEE_USER}")
        self.assertIn("EMPLOYEE -> HR", changes[0]["description"])

    def test_demotion_applies_to_open_sessions(self):
        hr = self.lab.login(HR_USER)
        finance = self.lab.login(FINANCE_USER)
        self.lab.step_up(finance, FINANCE_USER, f"change_role:{HR_USER}:EMPLOYEE")
        finance.request("change_role", username=HR_USER, new_role="EMPLOYEE")
        self.assertRefused("ACCESS_DENIED", hr.request, "list_employees")
        self.assertRefused("ACCESS_DENIED", hr.request, "prepare_payroll",
                           month=self.lab.free_month)

    def test_step_up_is_bound_to_one_action_and_single_use(self):
        finance = self.lab.login(FINANCE_USER)
        self.lab.step_up(finance, FINANCE_USER, f"change_role:{EMPLOYEE_USER}:HR")
        # A grant for one role change cannot be spent on a different one.
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "change_role",
                           username=EMPLOYEE_USER, new_role="FINANCE")
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "change_role",
                           username=EMPLOYEE_USER, new_role="HR")

    def test_step_up_grant_expires(self):
        finance = self.lab.login(FINANCE_USER)
        self.lab.step_up(finance, FINANCE_USER, f"change_role:{EMPLOYEE_USER}:HR")
        self.lab.clock.advance(181)
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "change_role",
                           username=EMPLOYEE_USER, new_role="HR")

    def test_step_up_rejects_wrong_password_and_wrong_otp(self):
        finance = self.lab.login(FINANCE_USER)
        purpose = f"change_role:{EMPLOYEE_USER}:HR"
        self.assertRefused("INVALID_CREDENTIALS", finance.request, "step_up_begin",
                           password="wrong", purpose=purpose)
        finance.request("step_up_begin", password=DEMO_PASSWORDS["FINANCE"], purpose=purpose)
        wrong = self.lab.inbox.wrong(self.lab.inbox.latest(FINANCE_USER))
        self.assertRefused("OTP_INCORRECT", finance.request, "step_up_verify", otp=wrong)
        self.assertRefused("STEP_UP_REQUIRED", finance.request, "change_role",
                           username=EMPLOYEE_USER, new_role="HR")

    def test_finance_cannot_change_its_own_role_or_remove_last_finance(self):
        finance = self.lab.login(FINANCE_USER)
        self.lab.step_up(finance, FINANCE_USER, f"change_role:{FINANCE_USER}:EMPLOYEE")
        self.assertRefused("ACCESS_DENIED", finance.request, "change_role",
                           username=FINANCE_USER, new_role="EMPLOYEE")
        self.assertRefused("ACCESS_DENIED", finance.request, "set_user_active",
                           username=FINANCE_USER, active=False)

    def test_deactivated_user_loses_access_at_once(self):
        employee = self.lab.login(EMPLOYEE_USER)
        finance = self.lab.login(FINANCE_USER)
        finance.request("set_user_active", username=EMPLOYEE_USER, active=False)
        self.assertRefused("SESSION_INVALID", employee.request, "my_profile")
        self.assertRefused("INVALID_CREDENTIALS", self.lab.connect().login, EMPLOYEE_USER,
                           DEMO_PASSWORDS["EMPLOYEE"])


if __name__ == "__main__":
    unittest.main()
