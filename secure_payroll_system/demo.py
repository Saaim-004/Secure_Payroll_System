"""demo.py - repeatable security demonstrations with saved evidence.

    python demo.py list              show the available demonstrations
    python demo.py all               run every sandbox demonstration
    python demo.py <name>            run one: auth, rbac, aes, rsa, tamper, sqli,
                                     transport, ports, scheduler, workflow, database
    python demo.py traffic --mode plaintext|secure
                                     send one login + salary-slip request to the
                                     RUNNING server (for a Wireshark capture)

How the sandbox demonstrations work
-----------------------------------
Each one builds a disposable laboratory (temporary database, freshly
generated keys, seeded synthetic data), starts the real server on a loopback
port and drives it with the real client over TCP. Your main database in
``data/`` is not touched, so a demonstration can be repeated at any time.

Every run prints its output and also saves it under ``evidence/`` with a
header stating when and where it was generated. The files contain genuine
program output only - nothing is typed in by hand.
"""
from __future__ import annotations

import argparse
import os
import platform
import socket
import sqlite3
import sys
import threading
import time
from datetime import date, datetime, timezone
from pathlib import Path

from client import PayrollClient, ServerError, verify_slip_signature
from config import APP_NAME, PROJECT_ROOT, load_settings
from lab import (EMPLOYEE_USER, FINANCE_USER, HR_USER, OTHER_EMPLOYEE_USER, LAB_RSA_BITS,
                 LabEnvironment, discard_cached_keys)
from protocol import MODE_PLAINTEXT, MODE_SECURE
from security import (DecryptionError, KeyStore, decrypt_field, field_aad,
                      generate_rsa_private_key, load_public_key, rsa_oaep_decrypt)
from seed_data import DEMO_PASSWORDS, previous_month
from sqli_demo import run_demo as run_sqli_lab

EVIDENCE = PROJECT_ROOT / "evidence"


# ================================================================ report ====
class Report:
    """Prints a demonstration transcript and saves the same text as evidence."""

    def __init__(self, title: str, folder: str, filename: str, environment: str):
        self.path = EVIDENCE / folder / filename
        self.lines: list[str] = []
        self(f"{APP_NAME} - demonstration evidence")
        self(f"Demonstration : {title}")
        self(f"Generated     : {datetime.now(timezone.utc).isoformat(timespec='seconds')} "
             "by demo.py (genuine program output, not edited)")
        self(f"Platform      : {platform.platform()}, Python {platform.python_version()}")
        self(f"Environment   : {environment}")
        self("=" * 78)

    def __call__(self, text: str = "") -> None:
        self.lines.append(text)
        print(text, flush=True)

    def step(self, number, text: str) -> None:
        self("")
        self(f"[{number}] {text}")

    def attempt(self, label: str, function, *args, **kwargs):
        """Run a request and record whether the server allowed or refused it."""
        try:
            result = function(*args, **kwargs)
        except ServerError as exc:
            self(f"    {label}")
            self(f"      -> REFUSED [{exc.code}] {exc.message}")
            return exc
        summary = result if not isinstance(result, dict) else {
            key: value for key, value in result.items()
            if key in ("status", "username", "role", "batch_id", "payroll_month", "action",
                       "employee_count", "approved_by", "slips_signed", "change_id",
                       "old_role", "new_role", "valid", "entries_checked",
                       "first_invalid_audit_id", "detail", "purpose")}
        self(f"    {label}")
        self(f"      -> OK {summary}")
        return result

    def save(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")
        print(f"\n[evidence saved] {self.path.relative_to(PROJECT_ROOT)}\n", flush=True)
        return self.path


SANDBOX = (f"isolated sandbox - temporary SQLite database, freshly generated RSA-{LAB_RSA_BITS} "
           "keys, synthetic seed data, real server and client over loopback TCP")


def hexdump(data: bytes, limit: int = 192) -> list[str]:
    lines = []
    for offset in range(0, min(len(data), limit), 16):
        chunk = data[offset:offset + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"      {offset:04x}  {hex_part:<47}  {text}")
    if len(data) > limit:
        lines.append(f"      ... ({len(data) - limit} more bytes)")
    return lines


def _short(token: str, length: int = 56) -> str:
    return token if len(token) <= length else token[:length] + "..."


# ======================================================== authentication ====
def demo_auth() -> None:
    r = Report("Password hashing, OTP multi-factor authentication and 3-attempt lockout",
               "11_authentication_mfa", "auth_mfa_lockout.txt", SANDBOX)
    lab = LabEnvironment(lockout_cooldown_seconds=300)
    try:
        r.step(1, "Passwords are stored only as salted bcrypt hashes")
        r("    Three employees share the demo password, yet every stored hash differs")
        r("    because bcrypt generates a unique random salt per password:")
        r("    (the sandbox uses bcrypt cost 4 for speed; the real system uses cost 12)")
        for row in lab.sql("SELECT username, password_hash FROM users "
                           "WHERE role = 'EMPLOYEE' ORDER BY username LIMIT 3"):
            r(f"      {row['username']:<8} {row['password_hash']}")

        r.step(2, "Employee login needs the password only")
        client = lab.connect()
        r.attempt(f"login {EMPLOYEE_USER} / correct password", client.login, EMPLOYEE_USER,
                  DEMO_PASSWORDS["EMPLOYEE"])

        r.step(3, "HR login needs password AND a 6-digit OTP (valid 3 minutes)")
        client = lab.connect()
        r.attempt(f"login {HR_USER} / correct password", client.login, HR_USER,
                  DEMO_PASSWORDS["HR"])
        r.attempt("request before the OTP is entered (list_employees)", client.request,
                  "list_employees")
        row = lab.sql("SELECT otp_hash, otp_salt, expires_at - issued_at AS ttl "
                      "FROM otp_challenges ORDER BY challenge_id DESC LIMIT 1")[0]
        r("    What the database stores for this challenge (never the code itself):")
        r(f"      otp_hash = {row['otp_hash']}")
        r(f"      otp_salt = {row['otp_salt']}   lifetime = {row['ttl']:.0f} seconds")
        code = lab.inbox.latest(HR_USER)
        r(f"    Code delivered through the development channel: {code}")
        r.attempt("verify_otp with a WRONG code", client.verify_otp, lab.inbox.wrong(code))
        r.attempt("verify_otp with the CORRECT code", client.verify_otp, code)
        r.attempt("request after MFA (list_employees)",
                  lambda: {"status": f"{len(client.request('list_employees')['employees'])} "
                                     "employees returned"})

        r.step(4, "An expired OTP is rejected")
        client = lab.connect()
        client.login(HR_USER, DEMO_PASSWORDS["HR"])
        code = lab.inbox.latest(HR_USER)
        lab.clock.advance(181)
        r("    (clock advanced by 181 seconds)")
        r.attempt("verify_otp with the correct but expired code", client.verify_otp, code)

        r.step(5, "Three consecutive wrong passwords lock the account")
        for attempt in (1, 2, 3):
            r.attempt(f"login {OTHER_EMPLOYEE_USER} / wrong password (attempt {attempt})",
                      lab.connect().login, OTHER_EMPLOYEE_USER, "wrong-password-1")
        r.attempt(f"login {OTHER_EMPLOYEE_USER} / CORRECT password while locked",
                  lab.connect().login, OTHER_EMPLOYEE_USER, DEMO_PASSWORDS["EMPLOYEE"])
        lab.clock.advance(301)
        r("    (clock advanced by 301 seconds - cooldown over)")
        r.attempt(f"login {OTHER_EMPLOYEE_USER} / correct password after cooldown",
                  lab.connect().login, OTHER_EMPLOYEE_USER, DEMO_PASSWORDS["EMPLOYEE"])

        r.step(6, "OTP guessing is stopped by the same lockout")
        client = lab.connect()
        client.login(FINANCE_USER, DEMO_PASSWORDS["FINANCE"])
        wrong = lab.inbox.wrong(lab.inbox.latest(FINANCE_USER))
        for attempt in (1, 2, 3):
            r.attempt(f"verify_otp wrong code (attempt {attempt})", client.verify_otp, wrong)
        r.attempt(f"login {FINANCE_USER} / correct password while locked",
                  lab.connect().login, FINANCE_USER, DEMO_PASSWORDS["FINANCE"])

        r.step(7, "Audit log entries written by the steps above")
        _print_audit(r, lab, ("LOGIN", "LOGIN_MFA", "OTP_VERIFICATION", "ACCOUNT_LOCKED"), 16)
    finally:
        lab.stop()
    r.save()


def _print_audit(r: Report, lab: LabEnvironment, actions: tuple, limit: int) -> None:
    entries = [e for e in lab.ctx.audit.query(limit=500) if e["action"] in actions]
    r(f"      {'#':>3} {'actor':<11} {'action':<22} {'result':<8} description")
    for entry in list(reversed(entries))[-limit:]:
        r(f"      {entry['audit_id']:>3} {entry['actor']:<11} {entry['action']:<22} "
          f"{entry['result']:<8} {entry['description'][:74]}")


# ================================================================== RBAC ====
def demo_rbac() -> None:
    r = Report("Role-based access control enforced on the server, with audit trail",
               "12_rbac_audit", "rbac_matrix_and_audit.txt", SANDBOX)
    lab = LabEnvironment()
    try:
        clients = {"EMPLOYEE": lab.login(EMPLOYEE_USER), "HR": lab.login(HR_USER),
                   "FINANCE": lab.login(FINANCE_USER)}
        # Requests are sent directly, bypassing the client menus. Parameters are
        # left out on purpose: a role that passes authorisation then stops at
        # validation, so nothing is changed while the matrix is built.
        probes = ["my_slips", "list_employees", "get_employee", "add_employee",
                  "record_attendance", "propose_salary_change", "prepare_payroll",
                  "decide_salary_change", "approve_payroll", "change_role", "list_users",
                  "view_audit_log"]
        r.step(1, "Same request sent by each role (hand-built requests, no menu involved)")
        r(f"      {'action':<24} {'EMPLOYEE':<12} {'HR':<12} FINANCE")
        for name in probes:
            cells = []
            for role in ("EMPLOYEE", "HR", "FINANCE"):
                try:
                    clients[role].request(name)
                    cells.append("allowed")
                except ServerError as exc:
                    cells.append({"ACCESS_DENIED": "DENIED",
                                  "STEP_UP_REQUIRED": "allowed+OTP"}.get(exc.code, "allowed"))
            r(f"      {name:<24} {cells[0]:<12} {cells[1]:<12} {cells[2]}")
        r("      'allowed'     = passed server-side authorisation")
        r("      'allowed+OTP' = role is authorised but password + fresh OTP is still required")
        r("      'DENIED'      = rejected with ACCESS_DENIED and written to the audit log")

        r.step(2, "Object-level rule: an employee can read only their own salary slip")
        other = lab.employee_id(OTHER_EMPLOYEE_USER)
        r.attempt(f"{EMPLOYEE_USER}: my_slip for own record", lambda: {
            "status": "own slip returned for " + clients["EMPLOYEE"].request(
                "my_slip", month=lab.signed_month)["slip"]["employee_name"]})
        r.attempt(f"{EMPLOYEE_USER}: my_slip with employee_id={other} ({OTHER_EMPLOYEE_USER})",
                  clients["EMPLOYEE"].request, "my_slip", month=lab.signed_month,
                  employee_id=other)
        r.attempt(f"{EMPLOYEE_USER}: get_employee {other}", clients["EMPLOYEE"].request,
                  "get_employee", employee_id=other)

        r.step(3, "Separation of duties")
        batch = clients["HR"].request("prepare_payroll", month=lab.free_month)
        r(f"    HR prepared batch #{batch['batch_id']} ({batch['status']})")
        r.attempt("HR: approve_payroll on the batch it prepared", clients["HR"].request,
                  "approve_payroll", batch_id=batch["batch_id"])
        r.attempt("HR: propose a change to its OWN salary", clients["HR"].request,
                  "propose_salary_change", employee_id=lab.employee_id(HR_USER),
                  new_gross="999999.00", reason="self increase attempt")
        r.attempt("HR: change_role (make itself Finance)", clients["HR"].request,
                  "change_role", username=HR_USER, new_role="FINANCE")
        r.attempt("Finance: prepare_payroll (preparation belongs to HR)",
                  clients["FINANCE"].request, "prepare_payroll", month=lab.current_month)
        r.attempt("Employee: an action that does not exist ('drop_database')",
                  clients["EMPLOYEE"].request, "drop_database")

        r.step(4, "Every denial above is in the audit log (viewed by Finance)")
        denied = clients["FINANCE"].request("view_audit_log", result="DENIED", limit=100)
        r(f"    DENIED entries: {len(denied['entries'])}")
        for entry in reversed(denied["entries"][:14]):
            r(f"      {entry['timestamp'][11:19]} {entry['actor']:<9} {str(entry['role']):<9}"
              f"{entry['action']:<24} {entry['description'][:66]}")
        r.attempt("HR: view_audit_log", clients["HR"].request, "view_audit_log")
        r.attempt("Finance: verify_audit_chain", clients["FINANCE"].request,
                  "verify_audit_chain")
    finally:
        lab.stop()
    r.save()


# =================================================================== AES ====
def demo_aes() -> None:
    r = Report("AES-256-GCM encryption of CNIC, bank account and salary data",
               "04_aes_encryption", "aes_ciphertext_vs_plaintext.txt", SANDBOX)
    lab = LabEnvironment()
    try:
        employee_id = lab.employee_id(EMPLOYEE_USER)
        r.step(1, "What SQLite actually stores (raw rows read straight from the file)")
        row = lab.sql("SELECT employee_code, full_name, cnic_enc, bank_account_enc "
                      "FROM employees WHERE employee_id = ?", (employee_id,))[0]
        r(f"    employees        : {row['employee_code']} {row['full_name']}")
        r(f"      cnic_enc         = {_short(row['cnic_enc'])}")
        r(f"      bank_account_enc = {_short(row['bank_account_enc'])}")
        salary = lab.sql("SELECT gross_salary_enc FROM salary_structures WHERE employee_id = ?",
                         (employee_id,))[0]
        r(f"    salary_structures: gross_salary_enc = {_short(salary['gross_salary_enc'])}")
        record = lab.sql("SELECT net_salary_enc, record_hmac FROM salary_records "
                         "WHERE employee_id = ? LIMIT 1", (employee_id,))[0]
        r(f"    salary_records   : net_salary_enc   = {_short(record['net_salary_enc'])}")
        r(f"                       record_hmac      = {record['record_hmac']}")

        r.step(2, "The same record through the application, as an authorised HR user")
        hr = lab.login(HR_USER)
        full = hr.request("get_employee", employee_id=employee_id)
        r(f"    cnic         = {full['cnic']}")
        r(f"    bank_account = {full['bank_account']}")
        r(f"    gross_salary = {full['gross_salary']}")

        r.step(3, "The plaintext values do not exist anywhere in the database files")
        with lab.ctx.db.read() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        raw = b"".join(path.read_bytes() for path in lab.settings.data_dir.glob("payroll.db*"))
        for label, value in (("CNIC", full["cnic"]), ("bank account", full["bank_account"]),
                             ("gross salary", full["gross_salary"])):
            found = value.encode() in raw
            r(f"    search {len(raw)} bytes of payroll.db for {label} '{value}': "
              f"{'FOUND (problem!)' if found else 'not found'}")

        r.step(4, "An unauthorised role cannot obtain the decrypted record")
        r.attempt(f"{EMPLOYEE_USER} (EMPLOYEE): get_employee", lab.login(EMPLOYEE_USER).request,
                  "get_employee", employee_id=employee_id)
        own = lab.login(EMPLOYEE_USER).request("my_profile")
        r(f"    An employee sees only a masked form of their own data: "
          f"{own['cnic_masked']} / {own['bank_account_masked']}")

        r.step(5, "Wrong key, wrong row and modified ciphertext are all rejected (GCM tag)")
        aad = field_aad("employees", "cnic", employee_id)
        token = row["cnic_enc"]
        for label, action in (
                ("decrypt with a different random 256-bit key",
                 lambda: decrypt_field(os.urandom(32), token, aad)),
                ("decrypt under another employee's row id (ciphertext moved between rows)",
                 lambda: lab.ctx.keystore.decrypt_field(
                     token, field_aad("employees", "cnic", employee_id + 1))),
                ("decrypt after changing one character of the ciphertext",
                 lambda: lab.ctx.keystore.decrypt_field(
                     token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:], aad))):
            try:
                action()
                r(f"    {label}: decrypted (problem!)")
            except DecryptionError as exc:
                r(f"    {label}: REJECTED ({exc})")
        r(f"    decrypt with the correct key and row: "
          f"{lab.ctx.keystore.decrypt_field(token, aad)}")

        r.step(6, "The AES key itself is protected with RSA-OAEP (key wrapping)")
        wrapped = KeyStore.wrapped_path(lab.settings, "data_key").read_bytes()
        r(f"    keys/wrapped/data_key.wrapped: {len(wrapped)} bytes of RSA-OAEP ciphertext")
        r(f"      first bytes: {wrapped[:24].hex()}...")
        try:
            rsa_oaep_decrypt(generate_rsa_private_key(LAB_RSA_BITS), wrapped)
            r("    unwrap with a different RSA private key: succeeded (problem!)")
        except DecryptionError as exc:
            r(f"    unwrap with a different RSA private key: REJECTED ({exc})")
        r("    unwrap with the key-encryption private key: 32-byte AES-256 key recovered "
          "(done by the server at start-up)")
        r("    The data key is never stored in SQLite and never leaves the server process.")
    finally:
        lab.stop()
    r.save()


# ========================================================= RSA signatures ====
def demo_rsa() -> None:
    r = Report("Finance approval with OTP and RSA-PSS digital signatures on salary slips",
               "05_rsa_signature", "rsa_signature_verification.txt", SANDBOX)
    lab = LabEnvironment()
    try:
        month = lab.free_month
        hr, finance, employee = (lab.login(HR_USER), lab.login(FINANCE_USER),
                                 lab.login(EMPLOYEE_USER))
        r.step(1, f"HR prepares the {month} payroll - it stays pending")
        batch = r.attempt("HR: prepare_payroll", hr.request, "prepare_payroll", month=month)
        batch_id = batch["batch_id"]
        pending = employee.request("my_slip", month=month)
        r(f"    Employee view: status {pending['slip']['approval_status']}, "
          f"signature = {pending['signature']}")

        r.step(2, "Only Finance, after password + OTP, can approve")
        r.attempt("HR: approve_payroll", hr.request, "approve_payroll", batch_id=batch_id)
        r.attempt("Finance: approve_payroll WITHOUT step-up", finance.request,
                  "approve_payroll", batch_id=batch_id)
        r.attempt("Finance: step_up_begin with a wrong password", finance.request,
                  "step_up_begin", password="not-the-password",
                  purpose=f"approve_payroll:{batch_id}")
        r.attempt("Finance: step_up_begin with the correct password", finance.request,
                  "step_up_begin", password=DEMO_PASSWORDS["FINANCE"],
                  purpose=f"approve_payroll:{batch_id}")
        r.attempt("Finance: step_up_verify with the OTP", finance.request, "step_up_verify",
                  otp=lab.inbox.latest(FINANCE_USER))
        approval = r.attempt("Finance: approve_payroll", finance.request, "approve_payroll",
                             batch_id=batch_id)
        r(f"    Signature algorithm: {approval['signature_algorithm']}, "
          f"key fingerprint {approval['signing_key_fingerprint']}")
        r.attempt("Finance: approve_payroll again (step-up is single-use)", finance.request,
                  "approve_payroll", batch_id=batch_id)

        r.step(3, "The employee receives the signed slip and verifies it locally")
        signed = employee.request("my_slip", month=month)
        slip = signed["slip"]
        r(f"    Slip: {slip['employee_code']} {slip['employee_name']} {slip['payroll_month']} "
          f"gross {slip['gross_salary']} net {slip['net_salary']} "
          f"approved by {slip['approved_by']}")
        r(f"    Signature (base64, {len(signed['signature'])} chars): "
          f"{signed['signature'][:60]}...")
        public_key = load_public_key(lab.settings.public_keys_dir / "signing_public.pem")
        r(f"    Verify with the pinned public key: "
          f"{'VALID' if verify_slip_signature(public_key, signed) else 'INVALID'}")

        r.step(4, "Any modification makes verification fail")
        forged = {**signed, "slip": {**slip, "net_salary": "999999.00"}}
        r(f"    net_salary changed to 999999.00      : "
          f"{'VALID (problem!)' if verify_slip_signature(public_key, forged) else 'INVALID'}")
        forged = {**signed, "slip": {**slip, "approved_by": "nobody"}}
        r(f"    approver name changed                : "
          f"{'VALID (problem!)' if verify_slip_signature(public_key, forged) else 'INVALID'}")
        other_slip = lab.login(OTHER_EMPLOYEE_USER).request("my_slip", month=month)
        forged = {**signed, "signature": other_slip["signature"]}
        r(f"    signature copied from another slip   : "
          f"{'VALID (problem!)' if verify_slip_signature(public_key, forged) else 'INVALID'}")
        attacker_key = generate_rsa_private_key(LAB_RSA_BITS).public_key()
        r(f"    verified with a different public key : "
          f"{'VALID (problem!)' if verify_slip_signature(attacker_key, signed) else 'INVALID'}")

        r.step(5, "The private signing key never leaves the server")
        key_reply = employee.request("get_signing_public_key")
        r(f"    get_signing_public_key returns only: {sorted(key_reply)}")
        r(f"    PEM header: {key_reply['public_key_pem'].splitlines()[0]}")
        check = finance.request("verify_batch", batch_id=batch_id)
        r(f"    Finance verify_batch: integrity_ok={check['integrity_ok']}, "
          f"batch_signature_valid={check['batch_signature_valid']}")
    finally:
        lab.stop()
    r.save()


# ============================================================== tampering ====
def demo_tamper() -> None:
    r = Report("Salary record integrity (HMAC-SHA256) and tamper detection",
               "06_tampering_detection", "salary_tampering_detected.txt", SANDBOX)
    lab = LabEnvironment()
    try:
        month = lab.free_month
        hr, employee = lab.login(HR_USER), lab.login(EMPLOYEE_USER)
        batch_id = hr.request("prepare_payroll", month=month)["batch_id"]
        employee_id = lab.employee_id(EMPLOYEE_USER)
        where = "batch_id = ? AND employee_id = ?"
        key = (batch_id, employee_id)
        original = dict(lab.sql(f"SELECT * FROM salary_records WHERE {where}", key)[0])

        def restore() -> None:
            lab.sql("UPDATE salary_records SET days_absent = ?, days_present = ?, "
                    f"net_salary_enc = ?, gross_salary_enc = ? WHERE {where}",
                    (original["days_absent"], original["days_present"],
                     original["net_salary_enc"], original["gross_salary_enc"], *key))

        def read_slip(label: str) -> None:
            result = r.attempt(label, employee.request, "my_slip", month=month)
            if isinstance(result, dict):
                r(f"      net salary {result['slip']['net_salary']}; "
                  f"{result['integrity_check']}")

        r.step(1, "A valid record passes integrity verification")
        r(f"    record_hmac stored with the row: {original['record_hmac']}")
        read_slip("employee reads own slip (untouched record)")

        r.step(2, "Insider edits an attendance column directly in SQLite")
        r(f"    SQL> UPDATE salary_records SET days_absent = {original['days_absent'] + 5} "
          "... (run with direct database access, bypassing the application)")
        lab.sql(f"UPDATE salary_records SET days_absent = ? WHERE {where}",
                (original["days_absent"] + 5, *key))
        read_slip("employee reads own slip")
        restore()

        r.step(3, "Insider overwrites the encrypted net salary with a plain number")
        r("    SQL> UPDATE salary_records SET net_salary_enc = '999999.00' ...")
        lab.sql(f"UPDATE salary_records SET net_salary_enc = '999999.00' WHERE {where}", key)
        read_slip("employee reads own slip")
        restore()

        r.step(4, "Insider copies the ciphertext of the highest salary into their own row")
        donor = lab.sql("SELECT net_salary_enc FROM salary_records WHERE batch_id = ? "
                        "AND employee_id = ?", (batch_id, lab.employee_id(FINANCE_USER)))[0]
        lab.sql(f"UPDATE salary_records SET net_salary_enc = ? WHERE {where}",
                (donor["net_salary_enc"], *key))
        r("    SQL> UPDATE salary_records SET net_salary_enc = <ciphertext of omar.fin> ...")
        read_slip("employee reads own slip")
        restore()

        r.step(5, "Insider who even holds the AES data key forges a valid ciphertext")
        forged = lab.ctx.keystore.encrypt_field(
            "999999.00", field_aad("salary_records", "net_salary", batch_id, employee_id))
        lab.sql(f"UPDATE salary_records SET net_salary_enc = ? WHERE {where}", (forged, *key))
        r("    The forged value decrypts correctly (AES-GCM passes), but the HMAC key is a")
        r("    separate key, so the record no longer matches its integrity value:")
        read_slip("employee reads own slip")
        r.attempt("HR: get_batch (tampered row is flagged, values withheld)", lambda: {
            "status": str([(rec["employee_code"], rec["integrity"]) for rec in
                           hr.request("get_batch", batch_id=batch_id)["records"]][:3])})
        finance = lab.login(FINANCE_USER)
        lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        r.attempt("Finance: approve_payroll on the tampered batch", finance.request,
                  "approve_payroll", batch_id=batch_id)
        restore()
        read_slip("after restoring the original row: employee reads own slip")

        r.step(6, "Insider marks the batch APPROVED in SQL to skip Finance")
        lab.sql("UPDATE payroll_batches SET status = 'APPROVED', approved_by = 'omar.fin', "
                "approved_at = '2026-01-01T00:00:00+00:00' WHERE batch_id = ?", (batch_id,))
        read_slip("employee reads own slip")
        lab.sql("UPDATE payroll_batches SET status = 'PENDING_FINANCE_APPROVAL', "
                "approved_by = NULL, approved_at = NULL WHERE batch_id = ?", (batch_id,))

        r.step(7, "INTEGRITY_FAILURE entries recorded during this demonstration")
        _print_audit(r, lab, ("INTEGRITY_FAILURE",), 8)
        r.step(8, "The audit log is tamper-evident too (HMAC hash chain)")
        r.attempt("Finance: verify_audit_chain (untouched log)", finance.request,
                  "verify_audit_chain")
        target = lab.sql("SELECT audit_id FROM audit_log WHERE action = 'INTEGRITY_FAILURE' "
                         "ORDER BY audit_id LIMIT 1")[0]["audit_id"]
        lab.sql("UPDATE audit_log SET description = 'nothing happened' WHERE audit_id = ?",
                (target,))
        r(f"    SQL> UPDATE audit_log SET description = 'nothing happened' "
          f"WHERE audit_id = {target}")
        r.attempt("Finance: verify_audit_chain (after the edit)", finance.request,
                  "verify_audit_chain")

    finally:
        lab.stop()
    r.save()


# ========================================================== SQL injection ====
def demo_sqli() -> None:
    r = Report("SQL injection: v1_vulnerable (string concatenation) vs v2_secure "
               "(parameterised)", "03_sql_injection", "sqli_v1_vs_v2.txt",
               "isolated laboratory database data/lab/sqli_lab.db with synthetic rows only")
    settings = load_settings()
    results = run_sqli_lab(settings.lab_db_path, out=r)
    r("")
    r("The payroll application's own search (database.search_employees) uses the v2")
    r("technique. The same payload sent to the running system returns nothing:")
    lab = LabEnvironment()
    try:
        hr = lab.login(HR_USER)
        rows = hr.request("search_employees", query="' OR '1'='1' --")["employees"]
        r(f"  search_employees(\"' OR '1'='1' --\") -> {len(rows)} row(s)")
        rows = hr.request("search_employees", query="Ayesha")["employees"]
        r(f"  search_employees(\"Ayesha\")          -> {len(rows)} row(s)")
        r.attempt("login with username \"omar.fin' --\" and a wrong password",
                  lab.connect().login, "omar.fin' --", "anything")
    finally:
        lab.stop()
    _audit_main_system("SQLI_DEMO", "SQL injection lab executed: v1 tautology returned "
                       f"{results['v1:tautology injection']} rows, v2 returned "
                       f"{results['v2:tautology injection']} rows")
    r.save()


def _audit_main_system(action: str, description: str) -> None:
    """Record a laboratory event in the main audit log when it is initialised."""
    settings = load_settings()
    if not (settings.db_path.exists() and KeyStore.exists(settings)):
        return
    try:
        from app import build_context
        build_context(settings).audit.log(actor="LAB_DEMO", role="SYSTEM", action=action,
                                          result="SUCCESS", description=description)
    except Exception as exc:   # the demo must not fail because auditing is unavailable
        print(f"(note: could not write the lab event to the main audit log: "
              f"{type(exc).__name__})")


# =============================================================== transport ====
class TapProxy:
    """A local TCP relay that records every byte it forwards.

    It stands in for a network eavesdropper (what Wireshark shows on the
    loopback interface): it sees the traffic but has no keys.
    """

    def __init__(self, target_port: int):
        self.target_port = target_port
        self.captured: list[tuple[str, bytes]] = []
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.port = self._listener.getsockname()[1]
        self._sockets: list[socket.socket] = []
        self._threads = [threading.Thread(target=self._run, daemon=True)]
        self._threads[0].start()

    def _run(self) -> None:
        try:
            client, _ = self._listener.accept()
            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
        except OSError:
            return
        self._sockets += [client, upstream]
        pumps = [threading.Thread(target=self._pump, args=(client, upstream, "client->server"),
                                  daemon=True),
                 threading.Thread(target=self._pump, args=(upstream, client, "server->client"),
                                  daemon=True)]
        self._threads += pumps
        for pump in pumps:
            pump.start()

    def _pump(self, source: socket.socket, sink: socket.socket, direction: str) -> None:
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                self.captured.append((direction, data))
                sink.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (source, sink):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self) -> None:
        for sock in [self._listener] + self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        for thread in self._threads:
            thread.join(timeout=2)

    @property
    def stream(self) -> bytes:
        return b"".join(data for _direction, data in self.captured)


def _tapped_session(lab: LabEnvironment, mode: str) -> tuple[TapProxy, dict]:
    """Employee login + salary slip request through the recording relay."""
    port = lab.server.port if mode == MODE_SECURE else lab.server.lab_port
    tap = TapProxy(port)
    keys = lab.settings.public_keys_dir
    client = PayrollClient("127.0.0.1", tap.port, mode=mode,
                           transport_public_key=load_public_key(keys / "transport_public.pem"),
                           signing_public_key=load_public_key(keys / "signing_public.pem"))
    client.connect()
    client.login(EMPLOYEE_USER, DEMO_PASSWORDS["EMPLOYEE"])
    slip = client.request("my_slip", month=lab.signed_month)
    client.request("logout")
    client.close()
    time.sleep(0.2)
    tap.close()
    return tap, slip


def demo_transport() -> None:
    r = Report("Socket transport: plaintext laboratory mode (A) versus encrypted mode (B)",
               "08_wireshark_captures", "transport_tap_plaintext_vs_encrypted.txt",
               SANDBOX + ". Bytes were recorded by a local TCP relay inside demo.py - this "
               "is NOT a Wireshark capture; capture your own with docs/WIRESHARK_GUIDE.md")
    lab = LabEnvironment(plaintext_lab=True)
    try:
        password = DEMO_PASSWORDS["EMPLOYEE"]
        for number, mode, title in ((1, MODE_PLAINTEXT, "MODE A - plaintext laboratory port"),
                                    (2, MODE_SECURE, "MODE B - encrypted port (default)")):
            tap, slip = _tapped_session(lab, mode)
            net = slip["slip"]["net_salary"]
            r.step(number, f"{title}: login as {EMPLOYEE_USER}, request salary slip, logout")
            r(f"    {len(tap.captured)} TCP segments, {len(tap.stream)} bytes recorded")
            shown = 0
            for direction, data in tap.captured:
                if shown == 4:
                    break
                shown += 1
                r(f"    segment {shown} {direction} ({len(data)} bytes)")
                for line in hexdump(data, 160):
                    r(line)
            r("    What an eavesdropper can find in the recorded bytes:")
            for label, needle in (("username", EMPLOYEE_USER), ("password", password),
                                  ("field name 'net_salary'", "net_salary"),
                                  ("net salary value", net),
                                  ("employee name", slip["slip"]["employee_name"])):
                found = needle.encode() in tap.stream
                r(f"      {label:<26} '{needle}': {'VISIBLE' if found else 'not present'}")

        r.step(3, "The default server refuses plaintext")
        try:
            bad = PayrollClient("127.0.0.1", lab.server.port, mode=MODE_PLAINTEXT)
            bad.connect()
            r("    plaintext hello on the encrypted port: accepted (problem!)")
        except Exception as exc:
            r(f"    plaintext hello on the encrypted port: REFUSED ({exc})")
        r("    The plaintext port exists only when the server is started with --lab-insecure.")

        r.step(4, "Conclusion")
        r("    Mode A exposes the password and the salary to anyone who can capture packets.")
        r("    Mode B shows only an RSA-OAEP wrapped session key and AES-256-GCM ciphertext;")
        r("    the password, OTPs and salary data never appear on the wire.")
    finally:
        lab.stop()
    r.save()


def demo_traffic(mode: str, host: str | None, port: int | None) -> int:
    """Generate one short session against the RUNNING server for Wireshark."""
    settings = load_settings()
    plaintext = mode == MODE_PLAINTEXT
    try:
        client = PayrollClient.from_settings(settings, plaintext_lab=plaintext, host=host,
                                             port=port)
        client.connect()
    except Exception as exc:
        print(f"Could not connect in {mode} mode: {exc}")
        print("Start the server first. Plaintext mode needs:  python server.py --lab-insecure")
        return 1
    print(f"Connected to {client.host}:{client.port} in {mode.upper()} mode.")
    try:
        result = client.login(EMPLOYEE_USER, DEMO_PASSWORDS["EMPLOYEE"])
        print(f"  login as {EMPLOYEE_USER}: {result['status']}")
        slips = client.request("my_slips")["slips"]
        if slips:
            slip = client.request("my_slip", month=slips[0]["payroll_month"])["slip"]
            print(f"  salary slip {slip['payroll_month']} received "
                  f"(net salary {slip['net_salary']})")
        client.request("logout")
    except ServerError as exc:
        print(f"  server refused: [{exc.code}] {exc.message}")
        return 1
    finally:
        client.close()
    print("Done. Stop the Wireshark capture now and apply the display filter "
          f"tcp.port == {client.port}")
    return 0


# =================================================================== ports ====
def _scan(ports: list[int]) -> dict[int, bool]:
    result = {}
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.5)
            result[port] = probe.connect_ex(("127.0.0.1", port)) == 0
    return result


def demo_ports() -> None:
    r = Report("Listening ports before and after hardening (Python TCP connect check)",
               "07_nmap_scans", "python_port_check_NOT_nmap.txt",
               SANDBOX + ". This is a Python socket connect check, NOT Nmap output; run the "
               "real scans with docs/NMAP_GUIDE.md and save them next to this file")
    before = LabEnvironment(plaintext_lab=True)
    try:
        ports = [before.server.port, before.server.lab_port]
        r.step(1, "Server started with --lab-insecure (before hardening)")
        for port, is_open in _scan(ports).items():
            r(f"    127.0.0.1:{port:<6} {'open' if is_open else 'closed'}   "
              f"({'encrypted application port' if port == ports[0] else 'PLAINTEXT lab port'})")
    finally:
        before.stop()
    after = LabEnvironment(plaintext_lab=False)
    try:
        r.step(2, "Server started normally (hardened default)")
        r(f"    127.0.0.1:{after.server.port:<6} "
          f"{'open' if _scan([after.server.port])[after.server.port] else 'closed'}   "
          "(encrypted application port)")
        r(f"    plaintext listener created: {'yes' if after.server.lab_port else 'no'}")
        r(f"    listening address: {after.settings.host} (loopback only - not reachable from "
          "other machines)")
    finally:
        after.stop()
    r.step(3, "Old ports after shutdown")
    for port, is_open in _scan(ports).items():
        r(f"    127.0.0.1:{port:<6} {'open' if is_open else 'closed'}")
    r("")
    r("Note: the sandbox uses random free ports. The real server uses 5050 (encrypted) and,")
    r("only with --lab-insecure, 5051 (plaintext).")
    r.save()


# =============================================================== scheduler ====
def demo_scheduler() -> None:
    r = Report("Automatic payroll preparation on the 23rd with duplicate guard",
               "10_scheduler", "scheduler_23rd_and_duplicate_guard.txt", SANDBOX)
    lab = LabEnvironment()
    try:
        today = date.today()
        month = lab.current_month
        day = lambda number: date(today.year, today.month, number)   # noqa: E731
        scheduler = lab.ctx.scheduler

        def batches() -> list:
            return [tuple(row) for row in lab.sql(
                "SELECT batch_id, status, prepared_by, prepared_via FROM payroll_batches "
                "WHERE payroll_month = ?", (month,))]

        r.step(1, f"Simulated date {day(22)} - one day before the payroll day")
        result = scheduler.run_once(today=day(22))
        r(f"    {result['action']}: {result['detail']}")
        r.step(2, f"Simulated date {day(23)} - the scheduler prepares the batch")
        result = scheduler.run_once(today=day(23))
        r(f"    {result['action']}: {result['detail']}")
        r(f"    payroll_batches for {month}: {batches()}")
        r.step(3, "The next checks on the same day and the following day do nothing")
        for simulated in (day(23), day(24)):
            result = scheduler.run_once(today=simulated)
            r(f"    {simulated}: {result['action']}: {result['detail']}")
        r.step(4, "Server restart: the guard is in the database, so it still holds")
        lab.stop_server()
        lab.start_server()
        result = lab.ctx.scheduler.run_once(today=day(25))
        r(f"    after restart, {day(25)}: {result['action']}: {result['detail']}")
        r(f"    payroll_batches for {month}: {batches()}  (still exactly one)")
        r.step(5, "Manual preparation of the same month by HR is refused as a duplicate")
        hr = lab.login(HR_USER)
        r.attempt(f"HR: prepare_payroll {month}", hr.request, "prepare_payroll", month=month)
        r.attempt("HR: scheduler_trigger (lab trigger through the client)", hr.request,
                  "scheduler_trigger")
        r.step(6, "The batch waits for Finance: password + OTP + RSA signature")
        batch_id = batches()[0][0]
        finance = lab.login(FINANCE_USER)
        r.attempt("Finance: approve_payroll without step-up", finance.request,
                  "approve_payroll", batch_id=batch_id)
        lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        r.attempt("Finance: approve_payroll after password + OTP", finance.request,
                  "approve_payroll", batch_id=batch_id)
        r.step(7, "Scheduler status as shown to HR")
        status = hr.request("scheduler_status")
        for key in ("payroll_day", "current_month", "current_month_batch",
                    "next_automatic_run", "last_check_result"):
            r(f"    {key:<20}: {status[key]}")
        for run in status["recent_runs"]:
            r(f"    scheduler_runs: {run['payroll_month']} {run['trigger_type']} "
              f"{run['outcome']} batch={run['batch_id']}")
    finally:
        lab.stop()

    r.step(8, "Background thread: a server whose calendar says it is the 23rd")
    simulated_today = date(today.year, today.month, 23)
    live = LabEnvironment(scheduler=True, today_provider=lambda: simulated_today)
    try:
        deadline = time.time() + 5
        rows: list = []
        while time.time() < deadline and not rows:
            time.sleep(0.1)
            rows = live.sql("SELECT batch_id, status, prepared_by, prepared_via "
                            "FROM payroll_batches WHERE payroll_month = ?", (month,))
        r(f"    scheduler thread running: {live.ctx.scheduler.running}")
        r(f"    batch created without any request: {[tuple(row) for row in rows]}")
        time.sleep(0.6)   # several more timer ticks
        count = live.sql("SELECT COUNT(*) FROM payroll_batches WHERE payroll_month = ?",
                         (month,))[0][0]
        r(f"    after several more timer ticks, batches for {month}: {count}")
    finally:
        live.stop()
    r.save()


# ================================================================ workflow ====
def demo_workflow() -> None:
    r = Report("End-to-end payroll workflow across all three roles",
               "09_payroll_approval", "full_payroll_workflow.txt", SANDBOX)
    lab = LabEnvironment()
    try:
        month = lab.free_month
        hr, finance = lab.login(HR_USER), lab.login(FINANCE_USER)
        r.step(1, "HR adds an employee (CNIC and bank account are encrypted on arrival)")
        created = hr.request(
            "add_employee", full_name="Faisal Demo", department="Engineering",
            designation="Intern", join_date=f"{previous_month(month, 1)}-01",
            cnic="00000-7654321-0", bank_account="PK00LABS0000000000000099",
            username="faisal", gross_salary="60000.00")
        r(f"    created {created['employee_code']} with login '{created['username']}' and a "
          "one-time temporary password")
        r.step(2, "The proposed salary needs Finance; HR cannot decide it")
        change_id = created["salary_change_id"]
        r.attempt("HR: decide_salary_change", hr.request, "decide_salary_change",
                  change_id=change_id, decision="APPROVE")
        r.attempt("Finance: decide_salary_change APPROVE", finance.request,
                  "decide_salary_change", change_id=change_id, decision="APPROVE")
        r.step(3, "HR records attendance (two absences for the new employee)")
        first_days = [d for d in range(1, 15)
                      if date(int(month[:4]), int(month[5:]), d).weekday() < 5][:2]
        for number in first_days:
            r.attempt(f"HR: record_attendance {month}-{number:02d} ABSENT", lambda n=number: {
                "status": hr.request("record_attendance", employee_id=created["employee_id"],
                                     date=f"{month}-{n:02d}", status="ABSENT")["status"]})
        r.step(4, "The new employee must change the temporary password at first login")
        newcomer = lab.connect()
        newcomer.login("faisal", created["temporary_password"])
        r.attempt("faisal: my_profile before changing the password", newcomer.request,
                  "my_profile")
        newcomer.request("change_password", old_password=created["temporary_password"],
                         new_password="Faisal#Lab2026")
        r("    password changed")
        r.step(5, f"HR prepares the {month} payroll")
        batch = r.attempt("HR: prepare_payroll", hr.request, "prepare_payroll", month=month)
        details = hr.request("get_batch", batch_id=batch["batch_id"])
        r(f"      {'code':<9} {'name':<16} {'W/P/A/L':<10} {'gross':>10} {'absence':>9} "
          f"{'statutory':>10} {'net':>11}")
        for rec in details["records"]:
            days = (f"{rec['working_days']}/{rec['days_present']}/{rec['days_absent']}/"
                    f"{rec['days_leave']}")
            r(f"      {rec['employee_code']:<9} {rec['employee_name']:<16} {days:<10} "
              f"{rec['gross_salary']:>10} {rec['absence_deduction']:>9} "
              f"{rec['statutory_deduction']:>10} {rec['net_salary']:>11}")
        r(f"      total net {details['total_net']}; status {details['status']}")
        r.step(6, "Finance reviews, authenticates again and signs")
        r.attempt("Finance: verify_batch", lambda: {"status": "integrity_ok=" + str(
            finance.request("verify_batch", batch_id=batch["batch_id"])["integrity_ok"])})
        lab.step_up(finance, FINANCE_USER, f"approve_payroll:{batch['batch_id']}")
        r.attempt("Finance: approve_payroll (after password + OTP)", finance.request,
                  "approve_payroll", batch_id=batch["batch_id"])
        r.step(7, "The employee views the slip and verifies the signature")
        slip = newcomer.request("my_slip", month=month)
        for label, key in (("Gross salary", "gross_salary"), ("Days absent", "days_absent"),
                           ("Absence deduction", "absence_deduction"),
                           ("Statutory deduction", "statutory_deduction"),
                           ("Net salary", "net_salary"), ("Status", "approval_status"),
                           ("Approved by", "approved_by")):
            r(f"      {label:<20}: {slip['slip'][key]}")
        r(f"      RSA-PSS signature verified locally: "
          f"{'VALID' if newcomer.verify_slip(slip) else 'INVALID'}")
        r.step(8, "Audit trail of the workflow (viewed by Finance)")
        entries = finance.request("view_audit_log", limit=200)["entries"]
        wanted = ("EMPLOYEE_CREATED", "SALARY_CHANGE_REQUESTED", "SALARY_CHANGE_DECISION",
                  "ATTENDANCE_RECORDED", "PASSWORD_CHANGE", "PAYROLL_GENERATION",
                  "PAYROLL_APPROVAL", "DIGITAL_SIGNATURE", "SLIP_ACCESS")
        for entry in reversed([e for e in entries if e["action"] in wanted]):
            r(f"      {entry['actor']:<9} {entry['action']:<24} {entry['result']:<8} "
              f"{entry['description'][:70]}")
    finally:
        lab.stop()
    r.save()


# ================================================================ database ====
def demo_database() -> None:
    r = Report("Database schema and what the tables contain",
               "02_database", "schema_and_sample_rows.txt", SANDBOX)
    lab = LabEnvironment()
    try:
        r.step(1, "Tables and row counts after seeding")
        with lab.ctx.db.read() as conn:
            tables = [row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            for table in tables:
                count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                r(f"    {table:<20} {count:>5} row(s)")
            r.step(2, "Constraints enforced by SQLite itself")
            checks = [
                ("second live batch for the same month",
                 "INSERT INTO payroll_batches(payroll_month, prepared_by, prepared_via, "
                 f"prepared_at) VALUES ('{lab.signed_month}', 'x', 'MANUAL', 'now')"),
                ("user with an unknown role",
                 "INSERT INTO users(username, password_hash, role, created_at) "
                 "VALUES ('x1', 'h', 'SUPERUSER', 'now')"),
                ("attendance for a non-existent employee (foreign key)",
                 "INSERT INTO attendance(employee_id, work_date, status, recorded_by, "
                 "recorded_at) VALUES (9999, '2026-01-05', 'PRESENT', 'x', 'now')"),
                ("duplicate username",
                 "INSERT INTO users(username, password_hash, role, created_at) "
                 f"VALUES ('{HR_USER}', 'h', 'HR', 'now')"),
            ]
            for label, statement in checks:
                try:
                    conn.execute("BEGIN")
                    conn.execute(statement)
                    conn.execute("ROLLBACK")
                    r(f"    {label}: accepted (problem!)")
                except sqlite3.IntegrityError as exc:
                    conn.execute("ROLLBACK")
                    r(f"    {label}: REJECTED ({exc})")
            r.step(3, "Sample rows exactly as stored")
            for table, columns in (
                    ("users", "username, role, substr(password_hash, 1, 29) || '...'"),
                    ("employees", "employee_code, full_name, substr(cnic_enc, 1, 40) || '...'"),
                    ("salary_records", "employee_code, payroll_month, "
                                       "substr(net_salary_enc, 1, 34) || '...', "
                                       "substr(record_hmac, 1, 16) || '...'"),
                    ("payroll_batches", "batch_id, payroll_month, status, prepared_by, "
                                        "approved_by")):
                r(f"    {table}:")
                for row in conn.execute(f"SELECT {columns} FROM {table} LIMIT 3"):
                    r("      " + " | ".join(str(cell) for cell in row))
    finally:
        lab.stop()
    r.save()


# ==================================================================== main ====
DEMOS = {
    "database": (demo_database, "schema, constraints and raw rows"),
    "auth": (demo_auth, "bcrypt, OTP (correct / wrong / expired), 3-attempt lockout"),
    "rbac": (demo_rbac, "role matrix, separation of duties, audit of denials"),
    "aes": (demo_aes, "ciphertext in SQLite vs authorised decryption, RSA key wrap"),
    "rsa": (demo_rsa, "Finance approval with OTP, RSA-PSS signature, forged slips rejected"),
    "tamper": (demo_tamper, "direct SQLite edits detected by HMAC / AES-GCM / signatures"),
    "sqli": (demo_sqli, "v1_vulnerable vs v2_secure"),
    "transport": (demo_transport, "bytes on the wire: plaintext mode vs encrypted mode"),
    "ports": (demo_ports, "open ports before and after hardening (Python check)"),
    "scheduler": (demo_scheduler, "23rd-of-month scheduler, duplicate guard, restart"),
    "workflow": (demo_workflow, "complete payroll run across Employee, HR and Finance"),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Secure Payroll System demonstrations")
    parser.add_argument("name", choices=[*DEMOS, "all", "list", "traffic"])
    parser.add_argument("--mode", choices=[MODE_PLAINTEXT, MODE_SECURE], default=MODE_SECURE,
                        help="for 'traffic': which server port to use")
    parser.add_argument("--host", help="for 'traffic': server address")
    parser.add_argument("--port", type=int, help="for 'traffic': server port")
    args = parser.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    if args.name == "list":
        print("Available demonstrations:")
        for name, (_function, summary) in DEMOS.items():
            print(f"  {name:<10} {summary}")
        print("  traffic    one session against the running server (Wireshark capture)")
        print("  all        every demonstration above except 'traffic'")
        return 0
    if args.name == "traffic":
        return demo_traffic(args.mode, args.host, args.port)
    try:
        for name in (DEMOS if args.name == "all" else [args.name]):
            print(f"\n{'#' * 78}\n# demo: {name}\n{'#' * 78}")
            DEMOS[name][0]()
    finally:
        discard_cached_keys()
    return 0


if __name__ == "__main__":
    sys.exit(main())
