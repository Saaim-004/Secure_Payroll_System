"""Login, OTP multi-factor authentication, lockout and password changes."""
from __future__ import annotations

import json
import unittest

from tests.base import FreshLabTestCase, LabTestCase
from tests.helpers import (DEMO_PASSWORDS, EMPLOYEE_USER, FINANCE_USER, HR_USER,
                           OTHER_EMPLOYEE_USER, ServerError)

EMPLOYEE_PASSWORD = DEMO_PASSWORDS["EMPLOYEE"]
HR_PASSWORD = DEMO_PASSWORDS["HR"]


class LoginTests(LabTestCase):
    def test_correct_employee_login(self):
        result = self.lab.connect().login(EMPLOYEE_USER, EMPLOYEE_PASSWORD)
        self.assertEqual(result["status"], "AUTHENTICATED")
        self.assertEqual(result["role"], "EMPLOYEE")

    def test_incorrect_password_is_rejected(self):
        client = self.lab.connect()
        self.assertRefused("INVALID_CREDENTIALS", client.login, "sara", "wrong-password")
        self.assertRefused("NOT_AUTHENTICATED", client.request, "my_profile")

    def test_unknown_user_gets_the_same_answer(self):
        known = self.assertRefused("INVALID_CREDENTIALS", self.lab.connect().login,
                                   "kamran", "wrong-password")
        unknown = self.assertRefused("INVALID_CREDENTIALS", self.lab.connect().login,
                                     "no.such.user", "wrong-password")
        self.assertEqual(known.message, unknown.message)       # no username enumeration

    def test_malformed_credentials_are_rejected(self):
        for username, password in ((None, None), (123, "x"), ("a' OR '1'='1", "x"),
                                   ("", ""), ("x" * 500, "y" * 500)):
            client = self.lab.connect()
            with self.assertRaises(ServerError) as caught:
                client.request("login", username=username, password=password)
            # Malformed names share one lockout bucket, so later attempts may
            # already be locked; either way nobody is signed in.
            self.assertIn(caught.exception.code, ("INVALID_CREDENTIALS", "ACCOUNT_LOCKED"))
            self.assertRefused("NOT_AUTHENTICATED", client.request, "whoami")

    def test_login_is_case_insensitive_for_usernames_only(self):
        result = self.lab.connect().login(EMPLOYEE_USER.upper(), EMPLOYEE_PASSWORD)
        self.assertEqual(result["username"], EMPLOYEE_USER)
        self.assertRefused("INVALID_CREDENTIALS", self.lab.connect().login, "nadia",
                           EMPLOYEE_PASSWORD.lower())

    def test_password_hashes_are_never_returned_to_clients(self):
        employee = self.lab.login(EMPLOYEE_USER)
        finance = self.lab.login(FINANCE_USER)
        hr = self.lab.login(HR_USER)
        replies = [employee.request("whoami"), employee.request("my_profile"),
                   hr.request("list_employees"), hr.request("get_employee", employee_id=1),
                   finance.request("list_users"), finance.request("view_audit_log", limit=200)]
        text = json.dumps(replies)
        self.assertNotIn("$2b$", text)
        self.assertNotIn("password_hash", text)

    def test_deactivated_account_cannot_log_in(self):
        self.lab.sql("UPDATE users SET is_active = 0 WHERE username = 'tariq'")
        self.assertRefused("INVALID_CREDENTIALS", self.lab.connect().login, "tariq",
                           EMPLOYEE_PASSWORD)
        self.lab.sql("UPDATE users SET is_active = 1 WHERE username = 'tariq'")


class OtpTests(FreshLabTestCase):
    def test_hr_and_finance_need_an_otp_and_employees_do_not(self):
        self.assertEqual(self.lab.connect().login(EMPLOYEE_USER, EMPLOYEE_PASSWORD)["status"],
                         "AUTHENTICATED")
        for user in (HR_USER, FINANCE_USER):
            client = self.lab.connect()
            result = client.login(user, DEMO_PASSWORDS["HR" if user == HR_USER
                                                       else "FINANCE"])
            self.assertEqual(result["status"], "OTP_REQUIRED")
            self.assertEqual(result["otp_ttl_seconds"], 180)
            self.assertRefused("NOT_AUTHENTICATED", client.request, "list_employees")

    def test_generated_otp_is_six_digits_and_delivered_once(self):
        self.lab.connect().login(HR_USER, HR_PASSWORD)
        code = self.lab.inbox.latest(HR_USER)
        self.assertRegex(code, r"^\d{6}$")
        self.assertEqual(self.lab.inbox.deliveries, [(HR_USER, "LOGIN")])

    def test_correct_otp_completes_the_login(self):
        client = self.lab.connect()
        client.login(HR_USER, HR_PASSWORD)
        result = client.verify_otp(self.lab.inbox.latest(HR_USER))
        self.assertEqual(result["status"], "AUTHENTICATED")
        self.assertTrue(client.request("whoami")["mfa_verified"])
        self.assertGreater(len(client.request("list_employees")["employees"]), 0)

    def test_incorrect_otp_is_rejected(self):
        client = self.lab.connect()
        client.login(HR_USER, HR_PASSWORD)
        wrong = self.lab.inbox.wrong(self.lab.inbox.latest(HR_USER))
        self.assertRefused("OTP_INCORRECT", client.verify_otp, wrong)
        self.assertRefused("NOT_AUTHENTICATED", client.request, "list_employees")
        # The genuine code still works after one mistake.
        self.assertEqual(client.verify_otp(self.lab.inbox.latest(HR_USER))["status"],
                         "AUTHENTICATED")

    def test_expired_otp_is_rejected(self):
        client = self.lab.connect()
        client.login(HR_USER, HR_PASSWORD)
        code = self.lab.inbox.latest(HR_USER)
        self.lab.clock.advance(181)                          # three minutes and one second
        self.assertRefused("OTP_EXPIRED", client.verify_otp, code)
        self.assertRefused("NOT_AUTHENTICATED", client.request, "list_employees")

    def test_otp_is_valid_just_before_expiry(self):
        client = self.lab.connect()
        client.login(HR_USER, HR_PASSWORD)
        self.lab.clock.advance(170)
        self.assertEqual(client.verify_otp(self.lab.inbox.latest(HR_USER))["status"],
                         "AUTHENTICATED")

    def test_otp_cannot_be_reused(self):
        first = self.lab.connect()
        first.login(HR_USER, HR_PASSWORD)
        code = self.lab.inbox.latest(HR_USER)
        first.verify_otp(code)
        second = self.lab.connect()
        second.login(HR_USER, HR_PASSWORD)
        if self.lab.inbox.latest(HR_USER) != code:           # new challenge, new code
            self.assertRefused("OTP_INCORRECT", second.verify_otp, code)

    def test_new_login_invalidates_the_previous_otp(self):
        first = self.lab.connect()
        first.login(HR_USER, HR_PASSWORD)
        old_code = self.lab.inbox.latest(HR_USER)
        second = self.lab.connect()
        second.login(HR_USER, HR_PASSWORD)
        self.assertRefused("OTP_INVALID", first.verify_otp, old_code)

    def test_otp_is_never_stored_or_logged_in_plaintext(self):
        client = self.lab.connect()
        client.login(HR_USER, HR_PASSWORD)
        code = self.lab.inbox.latest(HR_USER)
        client.verify_otp(code)
        row = self.lab.sql("SELECT otp_hash, otp_salt FROM otp_challenges")[0]
        self.assertEqual(len(row["otp_hash"]), 64)
        self.assertNotEqual(row["otp_hash"], code)
        for entry in self.lab.audit_actions():
            self.assertNotIn(code, json.dumps(entry))

    def test_otp_without_a_pending_challenge(self):
        self.assertRefused("NO_PENDING_OTP", self.lab.connect().verify_otp, "123456")


class LockoutTests(FreshLabTestCase):
    lab_options = {"lockout_cooldown_seconds": 300}

    def _fail_password(self, username: str, times: int) -> list[str]:
        codes = []
        for _ in range(times):
            try:
                self.lab.connect().login(username, "wrong-password")
            except ServerError as exc:
                codes.append(exc.code)
        return codes

    def test_three_failed_passwords_lock_the_account(self):
        self.assertEqual(self._fail_password(OTHER_EMPLOYEE_USER, 3),
                         ["INVALID_CREDENTIALS", "INVALID_CREDENTIALS", "ACCOUNT_LOCKED"])
        # Even the correct password is refused while the account is locked.
        self.assertRefused("ACCOUNT_LOCKED", self.lab.connect().login, OTHER_EMPLOYEE_USER,
                           EMPLOYEE_PASSWORD)

    def test_lock_expires_after_the_cooldown(self):
        self._fail_password(OTHER_EMPLOYEE_USER, 3)
        self.lab.clock.advance(299)
        self.assertRefused("ACCOUNT_LOCKED", self.lab.connect().login, OTHER_EMPLOYEE_USER,
                           EMPLOYEE_PASSWORD)
        self.lab.clock.advance(2)
        self.assertEqual(self.lab.connect().login(OTHER_EMPLOYEE_USER,
                                                  EMPLOYEE_PASSWORD)["status"],
                         "AUTHENTICATED")

    def test_two_failures_then_success_resets_the_counter(self):
        self._fail_password(OTHER_EMPLOYEE_USER, 2)
        self.lab.connect().login(OTHER_EMPLOYEE_USER, EMPLOYEE_PASSWORD)
        self.assertEqual(self._fail_password(OTHER_EMPLOYEE_USER, 2),
                         ["INVALID_CREDENTIALS", "INVALID_CREDENTIALS"])

    def test_lockout_is_per_account(self):
        self._fail_password(OTHER_EMPLOYEE_USER, 3)
        self.assertEqual(self.lab.connect().login(EMPLOYEE_USER, EMPLOYEE_PASSWORD)["status"],
                         "AUTHENTICATED")

    def test_three_wrong_otps_lock_the_account(self):
        client = self.lab.connect()
        client.login(FINANCE_USER, DEMO_PASSWORDS["FINANCE"])
        code = self.lab.inbox.latest(FINANCE_USER)
        wrong = self.lab.inbox.wrong(code)
        self.assertRefused("OTP_INCORRECT", client.verify_otp, wrong)
        self.assertRefused("OTP_INCORRECT", client.verify_otp, wrong)
        self.assertRefused("ACCOUNT_LOCKED", client.verify_otp, wrong)
        # The genuine code is now useless and a fresh login is refused.
        self.assertRefused("NO_PENDING_OTP", client.verify_otp, code)
        self.assertRefused("ACCOUNT_LOCKED", self.lab.connect().login, FINANCE_USER,
                           DEMO_PASSWORDS["FINANCE"])

    def test_password_success_does_not_reset_otp_guessing_budget(self):
        """Knowing the password must not give unlimited OTP guesses."""
        codes = []
        for _ in range(3):
            client = self.lab.connect()
            try:
                client.login(HR_USER, HR_PASSWORD)
                client.verify_otp(self.lab.inbox.wrong(self.lab.inbox.latest(HR_USER)))
            except ServerError as exc:
                codes.append(exc.code)
        self.assertEqual(codes, ["OTP_INCORRECT", "OTP_INCORRECT", "ACCOUNT_LOCKED"])

    def test_lockout_is_recorded_in_the_audit_log(self):
        self._fail_password(OTHER_EMPLOYEE_USER, 3)
        locked = self.lab.audit_actions("ACCOUNT_LOCKED")
        self.assertEqual(len(locked), 1)
        self.assertEqual(locked[0]["actor"], OTHER_EMPLOYEE_USER)
        self.assertEqual(locked[0]["result"], "DENIED")
        self.assertEqual(locked[0]["client_ip"], "127.0.0.1")
        self.assertEqual(len(self.lab.audit_actions("LOGIN", "FAILED")), 3)

    def test_finance_can_unlock_an_account(self):
        self._fail_password(OTHER_EMPLOYEE_USER, 3)
        finance = self.lab.login(FINANCE_USER)
        users = {u["username"]: u for u in finance.request("list_users")["users"]}
        self.assertTrue(users[OTHER_EMPLOYEE_USER]["locked"])
        self.assertTrue(finance.request("unlock_account",
                                        username=OTHER_EMPLOYEE_USER)["lockout_cleared"])
        self.assertEqual(self.lab.connect().login(OTHER_EMPLOYEE_USER,
                                                  EMPLOYEE_PASSWORD)["status"],
                         "AUTHENTICATED")

    def test_unknown_usernames_are_locked_like_real_ones(self):
        self.assertEqual(self._fail_password("ghost.user", 4),
                         ["INVALID_CREDENTIALS", "INVALID_CREDENTIALS", "ACCOUNT_LOCKED",
                          "ACCOUNT_LOCKED"])


class IpRateLimitTests(FreshLabTestCase):
    lab_options = {"ip_max_failed_attempts": 4, "ip_lockout_cooldown_seconds": 60}

    def test_failures_across_accounts_block_the_client_address(self):
        for name in ("sara", "kamran", "nadia", "tariq"):
            with self.assertRaises(ServerError):
                self.lab.connect().login(name, "wrong-password")
        self.assertRefused("ACCOUNT_LOCKED", self.lab.connect().login, EMPLOYEE_USER,
                           EMPLOYEE_PASSWORD)
        self.assertEqual(len(self.lab.audit_actions("IP_RATE_LIMITED")), 1)
        self.lab.clock.advance(61)
        self.assertEqual(self.lab.connect().login(EMPLOYEE_USER, EMPLOYEE_PASSWORD)["status"],
                         "AUTHENTICATED")


class PasswordChangeTests(FreshLabTestCase):
    def test_change_password(self):
        client = self.lab.login(EMPLOYEE_USER)
        client.request("change_password", old_password=EMPLOYEE_PASSWORD,
                       new_password="Brand#NewPass77")
        self.assertRefused("INVALID_CREDENTIALS", self.lab.connect().login, EMPLOYEE_USER,
                           EMPLOYEE_PASSWORD)
        self.assertEqual(self.lab.connect().login(EMPLOYEE_USER,
                                                  "Brand#NewPass77")["status"],
                         "AUTHENTICATED")

    def test_weak_or_unchanged_passwords_are_refused(self):
        client = self.lab.login(EMPLOYEE_USER)
        for candidate in ("short1", "nodigitsatall", "1234567890", EMPLOYEE_PASSWORD):
            self.assertRefused("VALIDATION_ERROR", client.request, "change_password",
                               old_password=EMPLOYEE_PASSWORD, new_password=candidate)

    def test_wrong_current_password_counts_towards_lockout(self):
        client = self.lab.login(EMPLOYEE_USER)
        for expected in ("INVALID_CREDENTIALS", "INVALID_CREDENTIALS", "ACCOUNT_LOCKED"):
            self.assertRefused(expected, client.request, "change_password",
                               old_password="not-it", new_password="Brand#NewPass77")
        # The server also terminates the session of the locked account.
        self.assertRefused("NOT_AUTHENTICATED", client.request, "my_profile")

    def test_logout_ends_the_session(self):
        client = self.lab.login(EMPLOYEE_USER)
        self.assertEqual(client.request("logout")["status"], "LOGGED_OUT")
        with self.assertRaises(Exception):
            client.request("my_profile")
        row = self.lab.sql("SELECT end_reason FROM sessions WHERE username = ?",
                           (EMPLOYEE_USER,))[0]
        self.assertEqual(row["end_reason"], "logout")


if __name__ == "__main__":
    unittest.main()
