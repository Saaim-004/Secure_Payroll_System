"""Database initialisation, constraints and encryption at rest."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from tests.base import LabTestCase
from tests.helpers import DEMO_PASSWORDS, HR_USER
import database as dbm
from database import Database


class DatabaseInitialisationTests(unittest.TestCase):
    def test_initialise_creates_every_table(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db = Database(Path(tmp) / "data" / "payroll.db")
            self.assertFalse(db.exists())
            db.initialise()
            self.assertTrue(db.exists())
            with db.read() as conn:
                tables = {row[0] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'")}
                foreign_keys = conn.execute("PRAGMA foreign_keys").fetchone()[0]
            for table in dbm.TABLES:
                self.assertIn(table, tables)
            self.assertEqual(foreign_keys, 1)

    def test_initialise_is_idempotent(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db = Database(Path(tmp) / "payroll.db")
            db.initialise()
            db.initialise()
            with db.read() as conn:
                self.assertEqual(conn.execute(
                    "SELECT value FROM schema_info WHERE key = 'version'").fetchone()[0],
                    str(dbm.SCHEMA_VERSION))

    def test_transaction_rolls_back_on_error(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db = Database(Path(tmp) / "payroll.db")
            db.initialise()
            with self.assertRaises(RuntimeError):
                with db.transaction() as conn:
                    dbm.set_scheduler_state(conn, "k", "v", "now")
                    raise RuntimeError("simulated failure")
            with db.read() as conn:
                self.assertEqual(dbm.get_scheduler_state(conn), {})


class ConstraintTests(LabTestCase):
    def _rejected(self, statement: str, params: tuple = ()) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.lab.sql(statement, params)

    def test_only_one_live_batch_per_month(self):
        self._rejected("INSERT INTO payroll_batches(payroll_month, prepared_by, prepared_via, "
                       "prepared_at) VALUES (?, 'x', 'MANUAL', 'now')", (self.lab.signed_month,))

    def test_role_must_be_one_of_three(self):
        self._rejected("INSERT INTO users(username, password_hash, role, created_at) "
                       "VALUES ('intruder', 'h', 'SUPERUSER', 'now')")

    def test_foreign_keys_are_enforced(self):
        self._rejected("INSERT INTO attendance(employee_id, work_date, status, recorded_by, "
                       "recorded_at) VALUES (9999, '2026-01-05', 'PRESENT', 'x', 'now')")

    def test_usernames_are_unique_case_insensitively(self):
        self._rejected("INSERT INTO users(username, password_hash, role, created_at) "
                       "VALUES (?, 'h', 'HR', 'now')", (HR_USER.upper(),))

    def test_one_attendance_mark_per_employee_per_day(self):
        row = self.lab.sql("SELECT employee_id, work_date FROM attendance LIMIT 1")[0]
        self._rejected("INSERT INTO attendance(employee_id, work_date, status, recorded_by, "
                       "recorded_at) VALUES (?, ?, 'ABSENT', 'x', 'now')", tuple(row))

    def test_invalid_statuses_are_rejected(self):
        self._rejected("UPDATE payroll_batches SET status = 'PAID'")
        self._rejected("UPDATE attendance SET status = 'HOLIDAY'")


class EncryptionAtRestTests(LabTestCase):
    def _database_bytes(self) -> bytes:
        with self.lab.ctx.db.read() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return b"".join(p.read_bytes() for p in self.lab.settings.data_dir.glob("payroll.db*"))

    def test_sensitive_columns_hold_only_ciphertext(self):
        checks = {"employees": ("cnic_enc", "bank_account_enc"),
                  "salary_structures": ("gross_salary_enc",),
                  "salary_changes": ("new_gross_enc",),
                  "salary_records": ("gross_salary_enc", "absence_deduction_enc",
                                     "statutory_deduction_enc", "net_salary_enc"),
                  "payroll_batches": ("total_net_enc",)}
        for table, columns in checks.items():
            for column in columns:
                values = [row[0] for row in self.lab.sql(f"SELECT {column} FROM {table}")]
                self.assertTrue(values, f"{table} is empty")
                for value in values:
                    self.assertTrue(value.startswith("gcm1:"), f"{table}.{column} = {value!r}")

    def test_plaintext_identity_and_salary_values_are_not_in_the_file(self):
        hr = self.lab.login(HR_USER)
        raw = self._database_bytes()
        for employee_id in (1, 2, 9):
            record = hr.request("get_employee", employee_id=employee_id)
            for field in ("cnic", "bank_account", "gross_salary"):
                self.assertNotIn(record[field].encode(), raw,
                                 f"plaintext {field} of employee {employee_id} found on disk")

    def test_authorised_user_gets_the_decrypted_values(self):
        record = self.lab.login(HR_USER).request("get_employee", employee_id=1)
        self.assertRegex(record["cnic"], r"^\d{5}-\d{7}-\d$")
        self.assertTrue(record["bank_account"].startswith("PK00LABS"))
        self.assertEqual(record["gross_salary"], "185000.00")

    def test_passwords_are_stored_as_bcrypt_hashes_only(self):
        hashes = [row[0] for row in self.lab.sql("SELECT password_hash FROM users")]
        self.assertEqual(len(set(hashes)), len(hashes))        # unique salt for everyone
        for value in hashes:
            self.assertTrue(value.startswith("$2b$"))
        raw = self._database_bytes()
        for password in DEMO_PASSWORDS.values():
            self.assertNotIn(password.encode(), raw)

    def test_identical_plaintexts_encrypt_differently(self):
        tokens = [row[0] for row in self.lab.sql("SELECT statutory_rate || net_salary_enc "
                                                 "FROM salary_records")]
        self.assertEqual(len(set(tokens)), len(tokens))


if __name__ == "__main__":
    unittest.main()
