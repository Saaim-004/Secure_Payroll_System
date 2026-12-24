"""End-to-end: real processes started exactly as a user starts them.

``python seed_data.py``, ``python server.py`` and ``python client.py`` run as
separate operating-system processes against a temporary PAYROLL_HOME. The
console client is driven through its keyboard input, and the one-time codes
are read from the server console, just as in a live demonstration.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.helpers import DEMO_PASSWORDS, PROJECT_ROOT
from seed_data import previous_month

OTP_LINE = re.compile(r"one-time code: (\d{6})")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class ConsoleSession:
    """A running ``client.py`` whose keyboard input the test types."""

    def __init__(self, env: dict, *extra_args: str):
        self.process = subprocess.Popen(
            [sys.executable, "-u", "client.py", "--plain", *extra_args], cwd=PROJECT_ROOT,
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace")

    def type(self, *lines: str) -> None:
        self.process.stdin.write("".join(line + "\n" for line in lines))
        self.process.stdin.flush()

    def finish(self, *lines: str) -> str:
        output, _ = self.process.communicate("".join(line + "\n" for line in lines),
                                             timeout=60)
        return output


class EndToEndProcessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="payroll-e2e-", ignore_cleanup_errors=True)
        cls.home = Path(cls.tmp.name)
        cls.port, cls.lab_port = _free_port(), _free_port()
        cls.env = {**os.environ, "PAYROLL_HOME": str(cls.home), "PAYROLL_PORT": str(cls.port),
                   "PAYROLL_LAB_PORT": str(cls.lab_port), "PAYROLL_RSA_BITS": "2048",
                   "PAYROLL_BCRYPT_ROUNDS": "5", "PYTHONUNBUFFERED": "1",
                   "PYTHONIOENCODING": "utf-8"}
        cls.seed_output = cls._run("seed_data.py").stdout
        cls.server = subprocess.Popen(
            [sys.executable, "-u", "server.py", "--lab-insecure", "--no-scheduler"],
            cwd=PROJECT_ROOT, env=cls.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace")
        cls.server_lines: list[str] = []
        threading.Thread(target=cls._read_server, daemon=True).start()
        deadline = time.time() + 30
        while time.time() < deadline and not any("Ctrl+C" in line
                                                 for line in cls.server_lines):
            time.sleep(0.1)
        today = time.strftime("%Y-%m")
        cls.free_month = previous_month(today, 1)
        cls.signed_month = previous_month(today, 2)

    @classmethod
    def _read_server(cls) -> None:
        for line in cls.server.stdout:
            cls.server_lines.append(line.rstrip("\n"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.terminate()
        try:
            cls.server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cls.server.kill()
        cls.server.stdout.close()
        cls.tmp.cleanup()

    @classmethod
    def _run(cls, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, *args], cwd=PROJECT_ROOT, env=env or cls.env,
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=180)

    def _otp_count(self) -> int:
        return sum(1 for line in self.server_lines if OTP_LINE.search(line))

    def _next_otp(self, already_seen: int) -> str:
        """Read the next one-time code from the server console."""
        deadline = time.time() + 20
        while time.time() < deadline:
            codes = [m.group(1) for line in self.server_lines
                     if (m := OTP_LINE.search(line))]
            if len(codes) > already_seen:
                return codes[-1]
            time.sleep(0.05)
        self.fail("the server did not print a one-time code")

    # ------------------------------------------------------------------ tests --
    def test_01_seed_and_server_start(self):
        self.assertIn("Seed complete.", self.seed_output)
        self.assertIn("hina.hr", self.seed_output)
        banner = "\n".join(self.server_lines)
        self.assertIn(f"127.0.0.1:{self.port}", banner)
        self.assertIn("LABORATORY MODE", banner)
        self.assertTrue((self.home / "data" / "payroll.db").exists())
        self.assertTrue((self.home / "keys" / "private" / "signing_private.pem").exists())

    def test_02_seeding_twice_changes_nothing(self):
        again = self._run("seed_data.py")
        self.assertEqual(again.returncode, 0)
        self.assertIn("nothing was changed", again.stdout)

    def test_03_employee_console_session(self):
        session = ConsoleSession(self.env)
        output = session.finish("1", "ayesha", DEMO_PASSWORDS["EMPLOYEE"],
                                "1", "",            # my profile, continue
                                "3", "",            # my salary slips, continue
                                "4", "", "",        # view slip (default month), continue
                                "0", "0")           # log out, exit
        self.assertIn("Signed in as ayesha (EMPLOYEE)", output)
        self.assertIn("Employee dashboard", output)
        self.assertIn("Ayesha Khan", output)
        self.assertIn(self.signed_month, output)
        self.assertIn("NET SALARY", output)
        self.assertIn("SIGNATURE VALID", output)
        self.assertIn("Logged out.", output)
        self.assertNotIn(DEMO_PASSWORDS["EMPLOYEE"], output)
        self.assertNotIn("List employees", output)             # HR menu is not offered

    def test_04_wrong_password_in_the_console(self):
        output = ConsoleSession(self.env).finish("1", "sara", "definitely-wrong", "", "0")
        self.assertIn("Invalid username or password.", output)
        self.assertNotIn("dashboard", output)

    def test_05_full_workflow_through_the_console(self):
        # --- HR: password + OTP from the server console, prepare the payroll ---
        seen = self._otp_count()
        hr = ConsoleSession(self.env)
        hr.type("1", "hina.hr", DEMO_PASSWORDS["HR"])
        otp = self._next_otp(seen)
        output = hr.finish(otp,
                           "1", "",                             # list employees
                           "11", self.free_month, "yes", "",    # prepare payroll
                           "12", "",                            # payroll batches
                           "0", "0")
        self.assertIn("Signed in as hina.hr (HR)", output)
        self.assertIn("HR dashboard", output)
        self.assertIn("Kamran Sheikh", output)
        self.assertIn("PENDING_FINANCE_APPROVAL", output)
        batch = re.search(r"Batch #(\d+) prepared", output)
        self.assertIsNotNone(batch, output[-1500:])
        batch_id = batch.group(1)

        # --- Finance: login OTP, then approval with password + a second OTP ---
        seen = self._otp_count()
        finance = ConsoleSession(self.env)
        finance.type("1", "omar.fin", DEMO_PASSWORDS["FINANCE"])
        finance.type(self._next_otp(seen))
        seen += 1
        finance.type("3", batch_id, "",                         # verify batch
                     "4", batch_id, "yes", DEMO_PASSWORDS["FINANCE"])
        output = finance.finish(self._next_otp(seen), "",
                                "12", "5", "", "", "", "",      # audit log, 5 entries
                                "13", "",                       # verify audit chain
                                "0", "0")
        self.assertIn("Finance / Admin dashboard", output)
        self.assertIn("Integrity check passed", output)
        self.assertIn(f"Batch #{batch_id} ({self.free_month}) APPROVED by omar.fin", output)
        self.assertIn("RSA-PSS-SHA256", output)
        self.assertIn("PAYROLL_APPROVAL", output)
        self.assertIn("Audit log hash chain is intact", output)

        # --- Employee: view, export and verify the signed slip ---
        output = ConsoleSession(self.env).finish(
            "1", "ayesha", DEMO_PASSWORDS["EMPLOYEE"],
            "4", self.free_month, "",                           # view + verify
            "5", self.free_month, "",                           # export
            "0", "0")
        self.assertIn("SIGNATURE VALID", output)
        self.assertIn("Salary slip exported to", output)
        exported = self.home / "exports" / f"slip_EMP-0001_{self.free_month}.json"
        self.assertTrue(exported.exists())

        # --- Offline verification with only the public key ---
        genuine = self._run("client.py", "--plain", "--verify-slip", str(exported))
        self.assertEqual(genuine.returncode, 0, genuine.stdout)
        self.assertIn("SIGNATURE VALID", genuine.stdout)
        document = json.loads(exported.read_text(encoding="utf-8"))
        document["slip"]["net_salary"] = "999999.00"
        forged = self.home / "exports" / "forged.json"
        forged.write_text(json.dumps(document), encoding="utf-8")
        result = self._run("client.py", "--plain", "--verify-slip", str(forged))
        self.assertEqual(result.returncode, 1)
        self.assertIn("SIGNATURE INVALID", result.stdout)

    def test_06_hr_menu_cannot_reach_finance_functions(self):
        seen = self._otp_count()
        hr = ConsoleSession(self.env)
        hr.type("1", "usman.hr", DEMO_PASSWORDS["HR"])
        output = hr.finish(self._next_otp(seen), "0", "0")
        self.assertIn("HR dashboard", output)
        for label in ("Approve and sign a batch", "View audit log", "Change a user's role"):
            self.assertNotIn(label, output)

    def test_07_traffic_generator_for_wireshark(self):
        secure = self._run("demo.py", "traffic", "--mode", "secure")
        self.assertEqual(secure.returncode, 0, secure.stdout + secure.stderr)
        self.assertIn("SECURE mode", secure.stdout)
        self.assertIn("salary slip", secure.stdout)
        plain = self._run("demo.py", "traffic", "--mode", "plaintext")
        self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
        self.assertIn("PLAINTEXT mode", plain.stdout)
        self.assertIn(f"tcp.port == {self.lab_port}", plain.stdout)

    def test_08_scheduler_command_line(self):
        status = self._run("scheduler.py", "status")
        self.assertEqual(status.returncode, 0, status.stdout + status.stderr)
        self.assertIn("Payroll scheduler status", status.stdout)
        first = self._run("scheduler.py", "trigger")
        self.assertIn("BATCH_CREATED", first.stdout)
        second = self._run("scheduler.py", "trigger")
        self.assertIn("SKIPPED_DUPLICATE", second.stdout)

    def test_09_log_files_contain_no_secrets(self):
        log_file = self.home / "logs" / "server.log"
        self.assertTrue(log_file.exists())
        logged = log_file.read_text(encoding="utf-8")
        self.assertIn("LOGIN", logged)
        codes = [m.group(1) for line in self.server_lines if (m := OTP_LINE.search(line))]
        for secret in [*DEMO_PASSWORDS.values(), *codes, "PRIVATE KEY"]:
            self.assertNotIn(secret, logged)

    def test_10_server_refuses_to_start_uninitialised(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as empty:
            env = {**self.env, "PAYROLL_HOME": empty, "PAYROLL_PORT": str(_free_port())}
            result = self._run("server.py", "--no-scheduler", env=env)
            self.assertEqual(result.returncode, 1)
            self.assertIn("python seed_data.py", result.stdout)


if __name__ == "__main__":
    unittest.main()
