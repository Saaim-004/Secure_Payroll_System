"""client.py - console client for the Secure Payroll System.

    python client.py                      connect to 127.0.0.1:5050 (encrypted)
    python client.py --plaintext-lab      connect to the plaintext lab port 5051
    python client.py --verify-slip FILE   verify an exported salary slip offline

The client never opens the database and holds no secret keys. It only has
two PUBLIC keys, copied from the server out of band (key pinning):

    keys/public/transport_public.pem   to set up the encrypted session
    keys/public/signing_public.pem     to verify Finance signatures on slips

Menus show only what a role may do, but that is a convenience: the server
re-checks every request.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
from datetime import date
from pathlib import Path

import validation as v
from config import (APP_NAME, APP_VERSION, ROLE_EMPLOYEE, ROLE_FINANCE, ROLE_HR, ROLES,
                    Settings, load_settings)
from protocol import (MODE_PLAINTEXT, MODE_SECURE, ProtocolError, client_handshake)
from security import (KeyStoreError, load_public_key, public_key_fingerprint,
                      verify_signed_document)
from ui import UI


class ServerError(Exception):
    """The server answered with an error response."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ============================================================ network API ==
class PayrollClient:
    """Small request/response API over the framed socket protocol."""

    def __init__(self, host: str, port: int, *, mode: str = MODE_SECURE,
                 transport_public_key=None, signing_public_key=None,
                 max_frame: int = 1_048_576, timeout: float = 30.0):
        self.host, self.port, self.mode = host, port, mode
        self._transport_key = transport_public_key
        self.signing_public_key = signing_public_key
        self._max_frame = max_frame
        self._timeout = timeout
        self._sock: socket.socket | None = None
        self._channel = None
        self._next_id = 0

    @classmethod
    def from_settings(cls, settings: Settings, *, plaintext_lab: bool = False,
                      host: str | None = None, port: int | None = None) -> "PayrollClient":
        """Build a client with the pinned public keys from ``keys/public``."""
        signing = load_public_key(settings.public_keys_dir / "signing_public.pem")
        if plaintext_lab:
            return cls(host or settings.host, port or settings.lab_plaintext_port,
                       mode=MODE_PLAINTEXT, signing_public_key=signing,
                       max_frame=settings.max_frame_bytes)
        transport = load_public_key(settings.public_keys_dir / "transport_public.pem")
        return cls(host or settings.host, port or settings.port, mode=MODE_SECURE,
                   transport_public_key=transport, signing_public_key=signing,
                   max_frame=settings.max_frame_bytes)

    @property
    def connected(self) -> bool:
        return self._channel is not None

    def connect(self) -> None:
        self.close()
        sock = socket.create_connection((self.host, self.port), timeout=self._timeout)
        try:
            self._channel = client_handshake(sock, mode=self.mode,
                                             transport_public_key=self._transport_key,
                                             max_frame=self._max_frame)
        except Exception:
            sock.close()
            raise
        self._sock = sock

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._channel = None

    def __enter__(self) -> "PayrollClient":
        self.connect()
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def request(self, action: str, **params) -> dict:
        if self._channel is None:
            raise ConnectionError("not connected to the server")
        self._next_id += 1
        self._channel.send({"id": self._next_id, "action": action, "params": params})
        response = self._channel.recv()
        if response.get("id") != self._next_id:
            raise ProtocolError("response does not match the request")
        if not response.get("ok"):
            error = response.get("error") or {}
            raise ServerError(str(error.get("code", "ERROR")),
                              str(error.get("message", "Request failed.")))
        return response.get("data") or {}

    # ---- convenience wrappers ------------------------------------------------
    def login(self, username: str, password: str) -> dict:
        return self.request("login", username=username, password=password)

    def verify_otp(self, otp: str) -> dict:
        return self.request("verify_otp", otp=otp)

    def step_up(self, password: str, purpose: str, otp: str | None = None,
                otp_provider=None) -> dict:
        """Password + fresh OTP for one sensitive Finance action."""
        self.request("step_up_begin", password=password, purpose=purpose)
        code = otp if otp is not None else otp_provider()
        return self.request("step_up_verify", otp=code)

    def verify_slip(self, slip_response: dict) -> bool:
        """Verify the Finance RSA-PSS signature locally with the pinned key."""
        return verify_slip_signature(self.signing_public_key, slip_response)


def verify_slip_signature(public_key, slip_response: dict) -> bool:
    """True only if ``signature`` is a valid RSA-PSS signature over the slip."""
    slip = slip_response.get("slip")
    signature = slip_response.get("signature")
    if not isinstance(slip, dict) or not signature or public_key is None:
        return False
    return verify_signed_document(public_key, slip, signature)


# ============================================================ console app ==
def _valid_month(text: str):
    return None if v.MONTH_RE.fullmatch(text) else "Use the format YYYY-MM, for example 2026-11."


def _valid_date(text: str):
    try:
        date.fromisoformat(text)
        return None
    except ValueError:
        return "Use the format YYYY-MM-DD, for example 2026-12-21."


def _valid_int(text: str):
    return None if text.isdigit() and int(text) > 0 else "Enter a positive whole number."


def _valid_amount(text: str):
    try:
        v.require_amount({"a": text}, "a")
        return None
    except Exception as exc:
        return getattr(exc, "message", "Enter an amount such as 85000.00.")


def _valid_pattern(pattern, hint: str):
    return lambda text: None if pattern.fullmatch(text) else hint


def _format_slip_pairs(slip: dict) -> list[tuple[str, object]]:
    rate = f"{float(slip['statutory_rate']) * 100:.2f}%"
    return [
        ("Employee ID", f"{slip['employee_code']} (#{slip['employee_id']})"),
        ("Employee name", slip["employee_name"]),
        ("Payroll month", slip["payroll_month"]),
        ("Working days", slip["working_days"]),
        ("Days present", f"{slip['days_present']}  (unmarked working days count as present)"),
        ("Days absent", slip["days_absent"]),
        ("Paid leave days", slip["days_leave"]),
        ("Gross salary", slip["gross_salary"]),
        ("Absence deduction", f"- {slip['absence_deduction']}"),
        (f"Statutory deduction (lab rate {rate})", f"- {slip['statutory_deduction']}"),
        ("NET SALARY", slip["net_salary"]),
        ("Approval status", slip["approval_status"]),
        ("Approved by", slip["approved_by"] or "-"),
        ("Approved at (UTC)", slip["approved_at"] or "-"),
    ]


class ConsoleApp:
    FATAL_CODES = {"SESSION_INVALID", "NOT_AUTHENTICATED", "ACCOUNT_LOCKED", "MFA_REQUIRED"}

    def __init__(self, settings: Settings, ui: UI, *, plaintext_lab: bool = False,
                 host: str | None = None, port: int | None = None):
        self.settings = settings
        self.ui = ui
        self.client = PayrollClient.from_settings(settings, plaintext_lab=plaintext_lab,
                                                  host=host, port=port)
        self.user: dict = {}
        self.exports_dir = settings.root / "exports"

    # ---- top level -----------------------------------------------------------
    def run(self) -> int:
        while True:
            self._welcome()
            choice = self.ui.menu([("Main menu", [("1", "Log in"),
                                                  ("2", "Verify an exported salary slip file"),
                                                  ("0", "Exit")])])
            if choice == "0":
                self.ui.line("Goodbye.")
                return 0
            if choice == "2":
                self._verify_slip_file()
                self.ui.pause()
                continue
            try:
                if self._login():
                    self._dashboard()
            except (ConnectionError, ProtocolError, OSError) as exc:
                self.ui.error(f"Connection problem: {exc}")
                self.ui.info("Check that the server is running (python server.py).")
                self.ui.pause()
            finally:
                self.client.close()
                self.user = {}

    def _welcome(self) -> None:
        if self.client.mode == MODE_SECURE:
            transport = "encrypted session (RSA-OAEP key exchange, AES-256-GCM messages)"
        else:
            transport = "PLAINTEXT LABORATORY MODE - traffic is NOT encrypted"
        self.ui.header(f"{APP_NAME}  v{APP_VERSION}",
                       f"Server {self.client.host}:{self.client.port}  |  {transport}")
        if self.client.mode == MODE_PLAINTEXT:
            self.ui.warning("Laboratory mode: use only the synthetic demo accounts.")

    def _login(self) -> bool:
        self.ui.section("Log in")
        username = self.ui.ask("Username").lower()
        password = self.ui.ask_secret("Password")
        self.client.connect()
        try:
            result = self.client.login(username, password)
            if result["status"] == "OTP_REQUIRED":
                self.ui.info("Password accepted. A 6-digit one-time code was sent through the "
                             "development channel (see the server console). It is valid for "
                             f"{result['otp_ttl_seconds'] // 60} minutes.")
                result = self._answer_otp(lambda code: self.client.verify_otp(code))
        except ServerError as exc:
            self.ui.error(exc.message)
            self.ui.pause()
            return False
        self.user = result
        self.ui.success(f"Signed in as {result['username']} ({result['role']}).")
        if result.get("must_change_password"):
            self.ui.warning("You are using a temporary password and must change it now.")
            if not self._change_password():
                return False
        return True

    def _answer_otp(self, submit):
        """Ask for the OTP until it is accepted or the server ends the challenge."""
        while True:
            code = self.ui.ask("One-time code", validator=lambda t: None if t.isdigit()
                               and len(t) == 6 else "The code has exactly 6 digits.")
            try:
                return submit(code)
            except ServerError as exc:
                if exc.code != "OTP_INCORRECT":
                    raise
                self.ui.error(exc.message)

    # ---- dashboards ----------------------------------------------------------
    def _dashboard(self) -> None:
        role = self.user["role"]
        sections = {ROLE_EMPLOYEE: self._employee_menu, ROLE_HR: self._hr_menu,
                    ROLE_FINANCE: self._finance_menu}[role]()
        actions = {key: handler for _title, items in sections for key, _label, handler in items}
        layout = [(title, [(key, label) for key, label, _h in items])
                  for title, items in sections]
        layout.append(("Session", [("0", "Log out")]))
        titles = {ROLE_EMPLOYEE: "Employee dashboard", ROLE_HR: "HR dashboard",
                  ROLE_FINANCE: "Finance / Admin dashboard"}
        transport = ("AES-256-GCM encrypted" if self.client.mode == MODE_SECURE
                     else "PLAINTEXT (lab)")
        while True:
            self.ui.header(titles[role], f"User {self.user['username']}  |  Role {role}  |  "
                                         f"Transport {transport}")
            choice = self.ui.menu(layout)
            if choice == "0":
                try:
                    self.client.request("logout")
                except (ServerError, ConnectionError, ProtocolError, OSError):
                    pass
                self.ui.success("Logged out.")
                return
            try:
                actions[choice]()
            except ServerError as exc:
                self.ui.error(f"{exc.message}  [{exc.code}]")
                if exc.code in self.FATAL_CODES:
                    self.ui.info("Your session has ended. Please log in again.")
                    self.ui.pause()
                    return
            except KeyboardInterrupt:
                self.ui.line("")
                self.ui.info("Operation cancelled.")
                continue
            self.ui.pause()

    def _self_service(self, start: int) -> list:
        items = [("My profile", self._my_profile), ("My attendance", self._my_attendance),
                 ("My salary slips", self._my_slips),
                 ("View salary slip and verify its signature", self._view_slip),
                 ("Export a salary slip to a file", self._export_slip),
                 ("Verify an exported salary slip file", self._verify_slip_file),
                 ("Change my password", self._change_password)]
        return [(str(start + i), label, handler) for i, (label, handler) in enumerate(items)]

    def _employee_menu(self) -> list:
        return [("My payroll", self._self_service(1))]

    def _hr_menu(self) -> list:
        return [
            ("Employees", [("1", "List employees", self._list_employees),
                           ("2", "Search employees", self._search_employees),
                           ("3", "View full employee record", self._view_employee),
                           ("4", "Add employee", self._add_employee),
                           ("5", "Update employee", self._update_employee)]),
            ("Attendance", [("6", "Record attendance", self._record_attendance),
                            ("7", "Mark all employees for a date", self._bulk_attendance),
                            ("8", "View employee attendance", self._view_attendance)]),
            ("Salaries", [("9", "Set / update a salary (needs Finance approval)",
                           self._propose_salary),
                          ("10", "Salary change requests", self._list_salary_changes)]),
            ("Payroll", [("11", "Prepare monthly payroll", self._prepare_payroll),
                         ("12", "Payroll batches", self._list_batches),
                         ("13", "View a payroll batch", self._view_batch),
                         ("14", "Scheduler status", self._scheduler_status),
                         ("15", "Trigger scheduler now (lab demo)", self._scheduler_trigger)]),
            ("My account", self._self_service(16)),
        ]

    def _finance_menu(self) -> list:
        return [
            ("Payroll approval", [("1", "Payroll batches", self._list_batches),
                                  ("2", "Review a payroll batch", self._view_batch),
                                  ("3", "Verify batch integrity and signatures",
                                   self._verify_batch),
                                  ("4", "Approve and sign a batch (password + OTP)",
                                   self._approve_batch),
                                  ("5", "Reject a batch", self._reject_batch)]),
            ("Salary changes", [("6", "Salary change requests", self._list_salary_changes),
                                ("7", "Approve / reject a salary change",
                                 self._decide_salary)]),
            ("Administration", [("8", "User accounts", self._list_users),
                                ("9", "Change a user's role (password + OTP)",
                                 self._change_role),
                                ("10", "Activate / deactivate an account", self._set_active),
                                ("11", "Unlock a locked account", self._unlock)]),
            ("Audit", [("12", "View audit log", self._audit_log),
                       ("13", "Verify audit log integrity", self._audit_chain)]),
            ("Reference", [("14", "List employees", self._list_employees),
                           ("15", "Scheduler status", self._scheduler_status)]),
            ("My account", self._self_service(16)),
        ]

    # ---- self-service --------------------------------------------------------
    def _my_profile(self) -> None:
        p = self.client.request("my_profile")
        self.ui.key_values("My profile", [
            ("Employee ID", f"{p['employee_code']} (#{p['employee_id']})"),
            ("Name", p["full_name"]), ("Department", p["department"]),
            ("Designation", p["designation"]), ("Email", p["email"]),
            ("Joined", p["join_date"]), ("Status", p["status"]),
            ("CNIC", p["cnic_masked"]), ("Bank account", p["bank_account_masked"]),
            ("Gross salary", p["gross_salary"] or "not set"),
            ("Login", f"{p['username']} ({p['role']})")])

    def _show_attendance(self, data: dict) -> None:
        s = data["summary"]
        self.ui.table(f"Attendance of {data['employee_name']} ({data['employee_code']}) "
                      f"for {data['month']}", ["Date", "Status", "Recorded by"],
                      [[r["date"], r["status"], r["recorded_by"]] for r in data["records"]])
        self.ui.info(f"Present {s['present']}   Absent {s['absent']}   Paid leave {s['leave']}")

    def _my_attendance(self) -> None:
        month = self.ui.ask("Month (YYYY-MM)", default=date.today().strftime("%Y-%m"),
                            validator=_valid_month)
        self._show_attendance(self.client.request("my_attendance", month=month))

    def _my_slips(self) -> list[dict]:
        slips = self.client.request("my_slips")["slips"]
        self.ui.table("My salary slips", ["Month", "Batch", "Status", "Approved at (UTC)"],
                      [[s["payroll_month"], s["batch_id"], s["approval_status"],
                        s["approved_at"] or "-"] for s in slips])
        return slips

    def _fetch_slip(self) -> dict | None:
        slips = self._my_slips()
        if not slips:
            return None
        month = self.ui.ask("Month (YYYY-MM)", default=slips[0]["payroll_month"],
                            validator=_valid_month)
        return self.client.request("my_slip", month=month)

    def _report_signature(self, response: dict) -> bool:
        if not response.get("signature"):
            self.ui.warning("This slip is not approved yet, so it carries no Finance "
                            "signature.")
            return False
        key = self.client.signing_public_key
        valid = verify_slip_signature(key, response)
        self.ui.key_values("Digital signature", [
            ("Algorithm", response.get("signature_algorithm") or "RSA-PSS-SHA256"),
            ("Verified with", "pinned public key keys/public/signing_public.pem"),
            ("Key fingerprint", public_key_fingerprint(key)),
            ("Signature (first 48 chars)", str(response["signature"])[:48] + "...")])
        if valid:
            self.ui.success("SIGNATURE VALID - this slip was approved by Finance and has not "
                            "been altered.")
        else:
            self.ui.error("SIGNATURE INVALID - the slip was modified or was not signed by "
                          "Finance. Do not trust it.")
        return valid

    def _view_slip(self) -> None:
        response = self._fetch_slip()
        if response is None:
            return
        self.ui.key_values("Salary slip", _format_slip_pairs(response["slip"]))
        self.ui.info(response.get("integrity_check", ""))
        self._report_signature(response)

    def _export_slip(self) -> None:
        response = self._fetch_slip()
        if response is None:
            return
        slip = response["slip"]
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        path = self.exports_dir / f"slip_{slip['employee_code']}_{slip['payroll_month']}.json"
        document = {"slip": slip, "signature": response.get("signature"),
                    "signature_algorithm": response.get("signature_algorithm")}
        path.write_text(json.dumps(document, indent=2), encoding="utf-8")
        self.ui.success(f"Salary slip exported to {path}")
        self.ui.info("Anyone holding the public key can verify this file: "
                     f"python client.py --verify-slip \"{path}\"")

    def _verify_slip_file(self) -> None:
        path = Path(self.ui.ask("Path of the exported slip file"))
        verify_slip_file(self.settings, self.ui, path)

    def _change_password(self) -> bool:
        old = self.ui.ask_secret("Current password")
        new = self.ui.ask_secret("New password (min 10 characters, letters and digits)")
        if new != self.ui.ask_secret("Repeat new password"):
            self.ui.error("The two new passwords do not match.")
            return False
        try:
            self.client.request("change_password", old_password=old, new_password=new)
        except ServerError as exc:
            self.ui.error(exc.message)
            if exc.code in self.FATAL_CODES:
                raise
            return False
        self.ui.success("Password changed.")
        return True

    # ---- HR ------------------------------------------------------------------
    def _list_employees(self) -> None:
        rows = self.client.request("list_employees")["employees"]
        self.ui.table("Employees", ["ID", "Code", "Name", "Department", "Designation",
                                    "Status", "Salary set", "Login", "Role"],
                      [[e["employee_id"], e["employee_code"], e["full_name"], e["department"],
                        e["designation"], e["status"], "yes" if e["has_salary"] else "no",
                        e["username"], e["role"]] for e in rows])

    def _search_employees(self) -> None:
        term = self.ui.ask("Name or employee code contains")
        rows = self.client.request("search_employees", query=term)["employees"]
        self.ui.table("Search results", ["ID", "Code", "Name", "Department", "Designation",
                                         "Status"],
                      [[e["employee_id"], e["employee_code"], e["full_name"], e["department"],
                        e["designation"], e["status"]] for e in rows])

    def _ask_employee_id(self) -> int:
        return int(self.ui.ask("Employee ID (number)", validator=_valid_int))

    def _view_employee(self) -> None:
        e = self.client.request("get_employee", employee_id=self._ask_employee_id())
        self.ui.key_values("Employee record (decrypted for authorised HR user)", [
            ("Employee ID", f"{e['employee_code']} (#{e['employee_id']})"),
            ("Name", e["full_name"]), ("Department", e["department"]),
            ("Designation", e["designation"]), ("Email", e["email"]),
            ("Joined", e["join_date"]), ("Status", e["status"]),
            ("CNIC", e["cnic"]), ("Bank account", e["bank_account"]),
            ("Gross salary", e["gross_salary"] or "not set"),
            ("Login", f"{e['username']} ({e['role']})")])
        self.ui.info("This access was recorded in the audit log.")

    def _add_employee(self) -> None:
        self.ui.section("Add employee (synthetic data only)")
        params = {
            "full_name": self.ui.ask("Full name", validator=_valid_pattern(
                v.NAME_RE, "Letters, spaces, dots, apostrophes and hyphens only.")),
            "department": self.ui.ask("Department"),
            "designation": self.ui.ask("Designation"),
            "email": self.ui.ask("Email (optional)", allow_empty=True, validator=_valid_pattern(
                v.EMAIL_RE, "Enter a valid email address.")) or None,
            "join_date": self.ui.ask("Join date (YYYY-MM-DD)",
                                     default=date.today().isoformat(), validator=_valid_date),
            "cnic": self.ui.ask("CNIC (00000-0000000-0)", validator=_valid_pattern(
                v.CNIC_RE, "CNIC format is 5 digits, 7 digits, 1 digit: 00000-0000000-0.")),
            "bank_account": self.ui.ask("Bank account / IBAN", validator=_valid_pattern(
                v.BANK_RE, "8-34 capital letters and digits, no spaces.")),
            "username": self.ui.ask("Login username", validator=_valid_pattern(
                v.USERNAME_RE, "3-32 characters: lowercase letters, digits, '_' or '.'.")),
            "gross_salary": self.ui.ask("Proposed gross salary (optional)", allow_empty=True,
                                        validator=_valid_amount) or None,
        }
        if not self.ui.confirm(f"Create employee {params['full_name']}?"):
            self.ui.info("Cancelled.")
            return
        result = self.client.request("add_employee", **params)
        self.ui.success(f"Employee {result['employee_code']} created "
                        f"(login '{result['username']}').")
        self.ui.key_values("Temporary password - shown once", [
            ("Username", result["username"]),
            ("Temporary password", result["temporary_password"])])
        self.ui.info(result["note"])

    def _update_employee(self) -> None:
        employee_id = self._ask_employee_id()
        self.ui.info("Leave a field empty to keep its current value.")
        fields = [("full_name", "Full name", None), ("department", "Department", None),
                  ("designation", "Designation", None), ("email", "Email", None),
                  ("status", "Status (ACTIVE / INACTIVE)", None),
                  ("cnic", "CNIC", _valid_pattern(v.CNIC_RE, "Format 00000-0000000-0.")),
                  ("bank_account", "Bank account / IBAN", _valid_pattern(
                      v.BANK_RE, "8-34 capital letters and digits."))]
        changes = {}
        for key, label, validator in fields:
            value = self.ui.ask(label, allow_empty=True, validator=validator)
            if value:
                changes[key] = value
        if not changes:
            self.ui.info("Nothing to update.")
            return
        if not self.ui.confirm(f"Update {', '.join(changes)} for employee #{employee_id}?"):
            self.ui.info("Cancelled.")
            return
        result = self.client.request("update_employee", employee_id=employee_id, **changes)
        self.ui.success("Updated: " + ", ".join(result["updated_fields"]))

    def _ask_status(self) -> str:
        return self.ui.ask("Status (PRESENT / ABSENT / LEAVE)", default="PRESENT",
                           validator=lambda t: None if t.upper() in
                           ("PRESENT", "ABSENT", "LEAVE") else
                           "Type PRESENT, ABSENT or LEAVE.").upper()

    def _record_attendance(self) -> None:
        result = self.client.request(
            "record_attendance", employee_id=self._ask_employee_id(),
            date=self.ui.ask("Date (YYYY-MM-DD)", default=date.today().isoformat(),
                             validator=_valid_date),
            status=self._ask_status())
        self.ui.success(f"Attendance saved: {result['date']} = {result['status']} "
                        f"(was {result['previous_status'] or 'not marked'}).")
        if result.get("warning"):
            self.ui.warning(result["warning"])

    def _bulk_attendance(self) -> None:
        result = self.client.request(
            "bulk_attendance",
            date=self.ui.ask("Date (YYYY-MM-DD)", default=date.today().isoformat(),
                             validator=_valid_date),
            status=self._ask_status())
        self.ui.success(f"{result['employees_marked']} employee(s) without a mark were set "
                        f"to {result['status']} on {result['date']}.")

    def _view_attendance(self) -> None:
        self._show_attendance(self.client.request(
            "view_attendance", employee_id=self._ask_employee_id(),
            month=self.ui.ask("Month (YYYY-MM)", default=date.today().strftime("%Y-%m"),
                              validator=_valid_month)))

    def _propose_salary(self) -> None:
        employee_id = self._ask_employee_id()
        amount = self.ui.ask("New gross salary", validator=_valid_amount)
        reason = self.ui.ask("Reason")
        if not self.ui.confirm(f"Submit salary {amount} for employee #{employee_id} to "
                               "Finance?"):
            self.ui.info("Cancelled.")
            return
        result = self.client.request("propose_salary_change", employee_id=employee_id,
                                     new_gross=amount, reason=reason)
        self.ui.success(f"Salary change #{result['change_id']} submitted. {result['note']}")

    def _list_salary_changes(self) -> None:
        rows = self.client.request("list_salary_changes")["changes"]
        self.ui.table("Salary change requests",
                      ["#", "Employee", "Old gross", "New gross", "Status", "Requested by",
                       "Decided by", "Reason"],
                      [[c["change_id"], f"{c['employee_code']} {c['full_name']}",
                        c["old_gross"] or "-", c["new_gross"], c["status"], c["requested_by"],
                        c["decided_by"] or "-", c["reason"]] for c in rows])

    def _prepare_payroll(self) -> None:
        month = self.ui.ask("Payroll month (YYYY-MM)", default=date.today().strftime("%Y-%m"),
                            validator=_valid_month)
        if not self.ui.confirm(f"Prepare the payroll batch for {month}?"):
            self.ui.info("Cancelled.")
            return
        result = self.client.request("prepare_payroll", month=month)
        self.ui.success(f"Batch #{result['batch_id']} prepared for {result['payroll_month']}: "
                        f"{result['employee_count']} employee(s).")
        self.ui.info(f"Status: {result['status']} - Finance must approve and sign it.")
        if result["skipped"]:
            self.ui.warning("Skipped (no approved salary or joined later): "
                            + ", ".join(result["skipped"]))

    def _list_batches(self) -> None:
        rows = self.client.request("list_batches")["batches"]
        self.ui.table("Payroll batches",
                      ["Batch", "Month", "Status", "Employees", "Total net", "Prepared by",
                       "Via", "Approved by"],
                      [[b["batch_id"], b["payroll_month"], b["status"], b["employee_count"],
                        b["total_net"], b["prepared_by"], b["prepared_via"],
                        b["approved_by"] or "-"] for b in rows])

    def _ask_batch_id(self) -> int:
        return int(self.ui.ask("Batch number", validator=_valid_int))

    def _view_batch(self) -> None:
        b = self.client.request("get_batch", batch_id=self._ask_batch_id())
        self.ui.key_values(f"Payroll batch #{b['batch_id']}", [
            ("Month", b["payroll_month"]), ("Status", b["status"]),
            ("Prepared by", f"{b['prepared_by']} via {b['prepared_via']} at "
                            f"{b['prepared_at']}"),
            ("Employees", b["employee_count"]), ("Total net", b["total_net"]),
            ("Approved by", b["approved_by"] or "-"), ("Approved at", b["approved_at"] or "-"),
            ("Batch signature", {True: "VALID (RSA-PSS)", False: "INVALID",
                                 None: "not signed yet"}[b["batch_signature_valid"]]),
            ("Notes", b["notes"] or "-")])
        self.ui.table("Salary records",
                      ["Code", "Name", "Days W/P/A/L", "Gross", "Absence ded.",
                       "Statutory ded.", "Net", "Integrity"],
                      [[r["employee_code"], r["employee_name"],
                        (f"{r['working_days']}/{r['days_present']}/{r['days_absent']}/"
                         f"{r['days_leave']}") if r["integrity"] == "OK" else "-",
                        r.get("gross_salary", "-"), r.get("absence_deduction", "-"),
                        r.get("statutory_deduction", "-"), r.get("net_salary", "-"),
                        r["integrity"]] for r in b["records"]])
        self._show_problems(b["problems"])

    def _show_problems(self, problems: list[str]) -> None:
        if not problems:
            self.ui.success("Integrity check passed for every record (AES-GCM + HMAC-SHA256).")
        for problem in problems:
            self.ui.error(problem)

    def _scheduler_status(self) -> None:
        s = self.client.request("scheduler_status")
        batch = s["current_month_batch"]
        self.ui.key_values("Payroll scheduler", [
            ("Thread running", "yes" if s["thread_running"] else "no"),
            ("Runs on day", s["payroll_day"]), ("Today", s["today"]),
            ("Current month", s["current_month"]),
            ("Batch for current month", f"#{batch['batch_id']} {batch['status']} "
                                        f"({batch['prepared_via']})" if batch else "none"),
            ("Next automatic run", s["next_automatic_run"]),
            ("Last check (UTC)", s["last_check_at"] or "-"),
            ("Last result", s["last_check_result"] or "-")])
        self.ui.table("Duplicate guard (scheduler_runs)",
                      ["Month", "Trigger", "Outcome", "Batch", "At (UTC)"],
                      [[r["payroll_month"], r["trigger_type"], r["outcome"], r["batch_id"],
                        r["triggered_at"]] for r in s["recent_runs"]])

    def _scheduler_trigger(self) -> None:
        self.ui.info("Laboratory trigger: runs the scheduler check now. Leave the date empty "
                     "to run for the current month, or enter a date to simulate that day.")
        simulated = self.ui.ask("Simulated date (YYYY-MM-DD, optional)", allow_empty=True,
                                validator=_valid_date)
        params = {"simulate_date": simulated} if simulated else {}
        result = self.client.request("scheduler_trigger", **params)
        report = self.ui.success if result["action"] == "BATCH_CREATED" else self.ui.warning
        report(f"{result['action']}: {result['detail']}")

    # ---- Finance -------------------------------------------------------------
    def _verify_batch(self) -> None:
        r = self.client.request("verify_batch", batch_id=self._ask_batch_id())
        self.ui.key_values(f"Verification of batch #{r['batch_id']} ({r['payroll_month']})", [
            ("Status", r["status"]), ("Records checked", r["records_checked"]),
            ("Tampered records", ", ".join(r["tampered_records"]) or "none"),
            ("Batch signature", {True: "VALID (RSA-PSS)", False: "INVALID",
                                 None: "not signed yet"}[r["batch_signature_valid"]])])
        self._show_problems(r["problems"])

    def _step_up(self, purpose: str) -> None:
        self.ui.info("Sensitive operation: confirm your password and a fresh one-time code.")
        password = self.ui.ask_secret("Password")
        self.client.request("step_up_begin", password=password, purpose=purpose)
        self.ui.info("A new one-time code was issued (see the server console).")
        self._answer_otp(lambda code: self.client.request("step_up_verify", otp=code))

    def _approve_batch(self) -> None:
        batch_id = self._ask_batch_id()
        if not self.ui.confirm(f"Approve and digitally sign payroll batch #{batch_id}? "
                               "This cannot be undone"):
            self.ui.info("Cancelled.")
            return
        self._step_up(f"approve_payroll:{batch_id}")
        r = self.client.request("approve_payroll", batch_id=batch_id)
        self.ui.success(f"Batch #{r['batch_id']} ({r['payroll_month']}) APPROVED by "
                        f"{r['approved_by']}.")
        self.ui.key_values("Digital signature", [
            ("Algorithm", r["signature_algorithm"]), ("Slips signed", r["slips_signed"]),
            ("Total net", r["total_net"]), ("Signing key", r["signing_key_fingerprint"])])

    def _reject_batch(self) -> None:
        batch_id = self._ask_batch_id()
        reason = self.ui.ask("Reason for rejection")
        if not self.ui.confirm(f"Reject payroll batch #{batch_id}?"):
            self.ui.info("Cancelled.")
            return
        r = self.client.request("reject_payroll", batch_id=batch_id, reason=reason)
        self.ui.success(f"Batch #{r['batch_id']} rejected. HR may prepare "
                        f"{r['payroll_month']} again.")

    def _decide_salary(self) -> None:
        self._list_salary_changes()
        change_id = int(self.ui.ask("Change number", validator=_valid_int))
        decision = self.ui.ask("Decision (APPROVE / REJECT)", validator=lambda t: None
                               if t.upper() in ("APPROVE", "REJECT")
                               else "Type APPROVE or REJECT.").upper()
        note = self.ui.ask("Note (optional)", allow_empty=True) or None
        if not self.ui.confirm(f"{decision} salary change #{change_id}?"):
            self.ui.info("Cancelled.")
            return
        r = self.client.request("decide_salary_change", change_id=change_id,
                                decision=decision, note=note)
        self.ui.success(f"Salary change #{r['change_id']} is now {r['status']}.")

    def _list_users(self) -> None:
        rows = self.client.request("list_users")["users"]
        self.ui.table("User accounts", ["Username", "Role", "Active", "Locked", "Employee"],
                      [[u["username"], u["role"], "yes" if u["is_active"] else "no",
                        "LOCKED" if u["locked"] else "-",
                        f"{u['employee_code'] or ''} {u['full_name'] or ''}".strip()]
                       for u in rows])

    def _change_role(self) -> None:
        self._list_users()
        username = self.ui.ask("Username").lower()
        new_role = self.ui.ask(f"New role ({' / '.join(ROLES)})", validator=lambda t: None
                               if t.upper() in ROLES else "Choose one of the listed roles."
                               ).upper()
        if not self.ui.confirm(f"Change the role of '{username}' to {new_role}?"):
            self.ui.info("Cancelled.")
            return
        self._step_up(f"change_role:{username}:{new_role}")
        r = self.client.request("change_role", username=username, new_role=new_role)
        self.ui.success(f"Role of '{r['username']}' changed {r['old_role']} -> "
                        f"{r['new_role']}.")

    def _set_active(self) -> None:
        username = self.ui.ask("Username").lower()
        active = self.ui.ask("New state (ACTIVE / INACTIVE)", validator=lambda t: None
                             if t.upper() in ("ACTIVE", "INACTIVE")
                             else "Type ACTIVE or INACTIVE.").upper() == "ACTIVE"
        if not self.ui.confirm(f"{'Activate' if active else 'Deactivate'} '{username}'?"):
            self.ui.info("Cancelled.")
            return
        r = self.client.request("set_user_active", username=username, active=active)
        self.ui.success(f"Account '{r['username']}' is now "
                        f"{'active' if r['is_active'] else 'inactive'}.")

    def _unlock(self) -> None:
        r = self.client.request("unlock_account", username=self.ui.ask("Username").lower())
        self.ui.success(f"Lockout cleared for '{r['username']}'." if r["lockout_cleared"]
                        else f"'{r['username']}' was not locked.")

    def _audit_log(self) -> None:
        self.ui.info("Optional filters - leave empty to show the latest entries.")
        params = {"limit": int(self.ui.ask("How many entries", default="30",
                                           validator=_valid_int))}
        for key, label in (("actor", "Actor (username)"),
                           ("action", "Action (e.g. LOGIN, ACCESS_DENIED)"),
                           ("result", "Result (SUCCESS / FAILED / DENIED)")):
            value = self.ui.ask(label, allow_empty=True)
            if value:
                params[key] = value
        rows = self.client.request("view_audit_log", **params)["entries"]
        self.ui.table("Audit log (newest first)",
                      ["#", "Time (UTC)", "Actor", "Role", "Action", "Result",
                       "Description  [record | client IP]"],
                      [[e["audit_id"], e["timestamp"][5:19].replace("T", " "), e["actor"],
                        e["role"] or "-", e["action"], e["result"],
                        f"{e['description']}  [{e['record_id'] or '-'} | "
                        f"{e['client_ip'] or 'local'}]"] for e in rows], keep_together=6)

    def _audit_chain(self) -> None:
        r = self.client.request("verify_audit_chain")
        if r["valid"]:
            self.ui.success(f"Audit log hash chain is intact ({r['entries_checked']} entries "
                            "verified).")
        else:
            self.ui.error("TAMPERING DETECTED: audit log chain breaks at entry "
                          f"#{r['first_invalid_audit_id']}.")


# ============================================================== utilities ==
def verify_slip_file(settings: Settings, ui: UI, path: Path) -> bool:
    """Offline verification of an exported slip using only the public key."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        slip = document["slip"]
        pairs = _format_slip_pairs(slip)
    except (OSError, ValueError, KeyError, TypeError):
        ui.error("The file could not be read as an exported salary slip.")
        return False
    try:
        key = load_public_key(settings.public_keys_dir / "signing_public.pem")
    except KeyStoreError as exc:
        ui.error(str(exc))
        return False
    ui.key_values(f"Salary slip from {path}", pairs)
    if not document.get("signature"):
        ui.warning("The file contains no signature (the slip was not approved when exported).")
        return False
    valid = verify_slip_signature(key, document)
    ui.info(f"Public key fingerprint: {public_key_fingerprint(key)}")
    if valid:
        ui.success("SIGNATURE VALID - approved by Finance and unmodified.")
    else:
        ui.error("SIGNATURE INVALID - the file was modified after signing or is forged.")
    return valid


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} console client")
    parser.add_argument("--host", help="server address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, help="server port (default 5050, lab 5051)")
    parser.add_argument("--plaintext-lab", action="store_true",
                        help="use the UNENCRYPTED laboratory port (Wireshark demo only)")
    parser.add_argument("--verify-slip", metavar="FILE",
                        help="verify an exported salary slip offline and exit")
    parser.add_argument("--plain", action="store_true", help="plain text output (no colours)")
    args = parser.parse_args(argv)
    settings = load_settings()
    ui = UI(plain=args.plain)

    if args.verify_slip:
        return 0 if verify_slip_file(settings, ui, Path(args.verify_slip)) else 1
    try:
        app = ConsoleApp(settings, ui, plaintext_lab=args.plaintext_lab, host=args.host,
                         port=args.port)
    except KeyStoreError as exc:
        ui.error(f"{exc}")
        ui.info("Run 'python seed_data.py' on the server first; the client needs the "
                "public keys in keys/public.")
        return 1
    try:
        return app.run()
    except KeyboardInterrupt:
        ui.line("\nInterrupted. Goodbye.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
