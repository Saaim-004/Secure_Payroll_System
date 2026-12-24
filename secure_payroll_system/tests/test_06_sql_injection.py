"""SQL injection: the attack works on v1_vulnerable and fails on v2_secure."""
from __future__ import annotations

import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

from tests.base import LabTestCase
from tests.helpers import DEMO_PASSWORDS, HR_USER
import sqli_demo
from sqli_demo import (LAB_EMPLOYEES, PAYLOAD_LOGIN_BYPASS, PAYLOAD_TAUTOLOGY, PAYLOAD_UNION,
                       v1_vulnerable, v1_vulnerable_login, v2_secure, v2_secure_login)


class SqlInjectionLabTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.conn = sqli_demo.create_lab_database(Path(self.tmp.name) / "lab" / "sqli_lab.db")

    def tearDown(self) -> None:
        self.conn.close()
        self.tmp.cleanup()

    def test_both_versions_agree_on_legitimate_input(self):
        vulnerable, _ = v1_vulnerable(self.conn, "lab_ayesha", "Ayesha")
        secure, _ = v2_secure(self.conn, "lab_ayesha", "Ayesha")
        self.assertEqual(vulnerable, secure)
        self.assertEqual(len(secure), 1)

    def test_injection_succeeds_on_v1(self):
        rows, query = v1_vulnerable(self.conn, "lab_ayesha", PAYLOAD_TAUTOLOGY)
        self.assertEqual(len(rows), len(LAB_EMPLOYEES))          # every employee's salary
        self.assertIn(PAYLOAD_TAUTOLOGY, query)                  # input became SQL code
        owners = {row[1] for row in rows}
        self.assertIn("Omar Siddiqui", owners)

    def test_union_injection_leaks_another_table_on_v1(self):
        rows, _ = v1_vulnerable(self.conn, "lab_ayesha", PAYLOAD_UNION)
        self.assertEqual({row[0] for row in rows}, {"lab_ayesha", "lab_bilal", "lab_omar"})
        self.assertTrue(all(len(row[1]) == 64 for row in rows))  # leaked password hashes

    def test_injection_is_prevented_on_v2(self):
        queries = set()
        for payload in (PAYLOAD_TAUTOLOGY, PAYLOAD_UNION, "%", "_", "'; DROP TABLE lab_users;--"):
            with self.subTest(payload=payload):
                rows, query = v2_secure(self.conn, "lab_ayesha", payload)
                self.assertEqual(rows, [])
                queries.add(query)
        self.assertEqual(len(queries), 1)        # the SQL text never depends on the input
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM lab_users").fetchone()[0], 3)

    def test_login_bypass_works_on_v1_and_fails_on_v2(self):
        account, _ = v1_vulnerable_login(self.conn, PAYLOAD_LOGIN_BYPASS, "anything")
        self.assertEqual(account, ("lab_omar", "FINANCE"))
        account, _ = v2_secure_login(self.conn, PAYLOAD_LOGIN_BYPASS, "anything")
        self.assertIsNone(account)
        self.assertIsNone(v2_secure_login(self.conn, "lab_omar", "wrong")[0])
        self.assertEqual(v2_secure_login(self.conn, "lab_omar", "lab-pass-omar")[0],
                         ("lab_omar", "FINANCE"))

    def test_run_demo_reports_both_outcomes(self):
        lines: list[str] = []
        results = sqli_demo.run_demo(Path(self.tmp.name) / "lab" / "demo.db", out=lines.append)
        self.assertEqual(results["v1:tautology injection"], len(LAB_EMPLOYEES))
        self.assertEqual(results["v2:tautology injection"], 0)
        self.assertEqual(results["v2:UNION injection (dump lab_users)"], 0)
        self.assertTrue(results["v1:login bypass"])
        self.assertFalse(results["v2:login bypass"])
        self.assertTrue(any("v1_vulnerable" in line for line in lines))


class IsolationTests(LabTestCase):
    def test_vulnerable_code_refuses_to_run_on_the_payroll_database(self):
        conn = sqlite3.connect(str(self.lab.settings.db_path))
        try:
            with self.assertRaises(RuntimeError):
                v1_vulnerable(conn, "ayesha", PAYLOAD_TAUTOLOGY)
            with self.assertRaises(RuntimeError):
                v1_vulnerable_login(conn, PAYLOAD_LOGIN_BYPASS, "x")
        finally:
            conn.close()

    def test_application_does_not_import_the_vulnerable_module(self):
        root = Path(sqli_demo.__file__).parent
        for name in ("server.py", "handlers.py", "database.py", "authentication.py",
                     "payroll.py", "client.py", "app.py", "scheduler.py", "rbac.py"):
            source = (root / name).read_text(encoding="utf-8")
            imported = re.search(r"^\s*(import|from)\s+sqli_demo\b", source, re.MULTILINE)
            self.assertIsNone(imported, f"{name} imports the vulnerable laboratory module")
            self.assertFalse("v1_vulnerable" in source, f"{name} references v1_vulnerable")

    def test_real_search_is_not_injectable(self):
        hr = self.lab.login(HR_USER)
        self.assertEqual(len(hr.request("search_employees", query="Ayesha")["employees"]), 1)
        for payload in (PAYLOAD_TAUTOLOGY, PAYLOAD_UNION, "%", "' OR 1=1 --"):
            with self.subTest(payload=payload):
                self.assertEqual(hr.request("search_employees", query=payload)["employees"],
                                 [])

    def test_real_login_is_not_injectable(self):
        for username in ("omar.fin' --", "' OR '1'='1", "omar.fin'/*"):
            with self.subTest(username=username):
                client = self.lab.connect()
                with self.assertRaises(Exception) as caught:
                    client.login(username, "anything")
                self.assertIn(caught.exception.code, ("INVALID_CREDENTIALS", "ACCOUNT_LOCKED"))
                self.assertRefused("NOT_AUTHENTICATED", client.request, "whoami")
        self.assertEqual(self.lab.connect().login("ayesha",
                                                  DEMO_PASSWORDS["EMPLOYEE"])["status"],
                         "AUTHENTICATED")

    def test_injection_text_in_data_fields_is_stored_as_data(self):
        hr = self.lab.login(HR_USER)
        hr.request("update_employee", employee_id=3,
                   department="Ops'); DROP TABLE employees;--")
        self.assertEqual(hr.request("get_employee", employee_id=3)["department"],
                         "Ops'); DROP TABLE employees;--")
        self.assertEqual(self.lab.sql("SELECT COUNT(*) FROM employees")[0][0], 10)


if __name__ == "__main__":
    unittest.main()
