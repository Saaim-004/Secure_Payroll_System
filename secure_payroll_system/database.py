"""database.py - SQLite schema, transactions and every SQL statement.

Security rules enforced here
----------------------------
* Every statement is parameterised (``?`` placeholders). No value supplied by
  a user is ever concatenated into SQL text. The only intentionally unsafe
  query in the project lives in ``sqli_demo.py`` and uses a separate
  laboratory database.
* Sensitive columns (``*_enc``) only ever receive AES-256-GCM tokens produced
  by ``security.KeyStore``; this module never sees a key.
* All writes run inside ``BEGIN IMMEDIATE`` transactions, so a failure rolls
  the whole operation back and concurrent writers are serialised.
"""
from __future__ import annotations

import sqlite3
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS employees (
    employee_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_code    TEXT    NOT NULL UNIQUE,
    full_name        TEXT    NOT NULL,
    department       TEXT    NOT NULL,
    designation      TEXT    NOT NULL,
    email            TEXT,
    join_date        TEXT    NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'ACTIVE'
                     CHECK (status IN ('ACTIVE', 'INACTIVE')),
    cnic_enc         TEXT    NOT NULL,          -- AES-256-GCM token
    bank_account_enc TEXT    NOT NULL,          -- AES-256-GCM token
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash        TEXT    NOT NULL,      -- bcrypt, salt embedded
    role                 TEXT    NOT NULL
                         CHECK (role IN ('EMPLOYEE', 'HR', 'FINANCE')),
    employee_id          INTEGER UNIQUE REFERENCES employees(employee_id),
    is_active            INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    created_at           TEXT    NOT NULL,
    password_changed_at  TEXT
);

CREATE TABLE IF NOT EXISTS attendance (
    attendance_id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id   INTEGER NOT NULL REFERENCES employees(employee_id),
    work_date     TEXT    NOT NULL,
    status        TEXT    NOT NULL CHECK (status IN ('PRESENT', 'ABSENT', 'LEAVE')),
    recorded_by   TEXT    NOT NULL,
    recorded_at   TEXT    NOT NULL,
    UNIQUE (employee_id, work_date)
);

CREATE TABLE IF NOT EXISTS salary_changes (
    change_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id    INTEGER NOT NULL REFERENCES employees(employee_id),
    old_gross_enc  TEXT,                         -- AES-256-GCM token or NULL
    new_gross_enc  TEXT    NOT NULL,             -- AES-256-GCM token
    reason         TEXT    NOT NULL,
    status         TEXT    NOT NULL DEFAULT 'PENDING'
                   CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    requested_by   TEXT    NOT NULL,
    requested_at   TEXT    NOT NULL,
    decided_by     TEXT,
    decided_at     TEXT,
    decision_note  TEXT
);
-- At most one open salary change per employee.
CREATE UNIQUE INDEX IF NOT EXISTS ux_salary_change_pending
    ON salary_changes(employee_id) WHERE status = 'PENDING';

CREATE TABLE IF NOT EXISTS salary_structures (
    employee_id        INTEGER PRIMARY KEY REFERENCES employees(employee_id),
    gross_salary_enc   TEXT    NOT NULL,         -- AES-256-GCM token
    effective_from     TEXT    NOT NULL,
    approved_change_id INTEGER REFERENCES salary_changes(change_id),
    updated_at         TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS payroll_batches (
    batch_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    payroll_month       TEXT    NOT NULL
                        CHECK (payroll_month GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]'),
    status              TEXT    NOT NULL DEFAULT 'PENDING_FINANCE_APPROVAL'
                        CHECK (status IN ('PENDING_FINANCE_APPROVAL', 'APPROVED', 'REJECTED')),
    prepared_by         TEXT    NOT NULL,
    prepared_via        TEXT    NOT NULL
                        CHECK (prepared_via IN ('MANUAL', 'SCHEDULER', 'LAB_TRIGGER')),
    prepared_at         TEXT    NOT NULL,
    employee_count      INTEGER NOT NULL DEFAULT 0,
    total_net_enc       TEXT,                    -- AES-256-GCM token
    notes               TEXT,
    approved_by         TEXT,
    approved_at         TEXT,
    rejected_by         TEXT,
    rejected_at         TEXT,
    rejection_reason    TEXT,
    batch_signature     TEXT,                    -- RSA-PSS, base64
    signature_algorithm TEXT
);
-- Duplicate guard: only one live (non-rejected) batch may exist per YYYY-MM.
CREATE UNIQUE INDEX IF NOT EXISTS ux_payroll_month_live
    ON payroll_batches(payroll_month) WHERE status <> 'REJECTED';

CREATE TABLE IF NOT EXISTS salary_records (
    record_id               INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id                INTEGER NOT NULL REFERENCES payroll_batches(batch_id),
    employee_id             INTEGER NOT NULL REFERENCES employees(employee_id),
    employee_code           TEXT    NOT NULL,
    employee_name           TEXT    NOT NULL,
    payroll_month           TEXT    NOT NULL,
    working_days            INTEGER NOT NULL CHECK (working_days > 0),
    days_present            INTEGER NOT NULL CHECK (days_present >= 0),
    days_absent             INTEGER NOT NULL CHECK (days_absent >= 0),
    days_leave              INTEGER NOT NULL CHECK (days_leave >= 0),
    statutory_rate          TEXT    NOT NULL,
    gross_salary_enc        TEXT    NOT NULL,    -- AES-256-GCM token
    absence_deduction_enc   TEXT    NOT NULL,    -- AES-256-GCM token
    statutory_deduction_enc TEXT    NOT NULL,    -- AES-256-GCM token
    net_salary_enc          TEXT    NOT NULL,    -- AES-256-GCM token
    record_hmac             TEXT    NOT NULL,    -- HMAC-SHA256, hex
    slip_signature          TEXT,                -- RSA-PSS, base64 (after approval)
    signed_at               TEXT,
    created_at              TEXT    NOT NULL,
    UNIQUE (batch_id, employee_id)
);
CREATE INDEX IF NOT EXISTS ix_salary_records_employee
    ON salary_records(employee_id, payroll_month);

CREATE TABLE IF NOT EXISTS otp_challenges (
    challenge_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT    NOT NULL,
    purpose      TEXT    NOT NULL,
    otp_salt     TEXT    NOT NULL,
    otp_hash     TEXT    NOT NULL,               -- keyed HMAC, never the OTP itself
    issued_at    REAL    NOT NULL,
    expires_at   REAL    NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    consumed     INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
    client_ip    TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id      TEXT PRIMARY KEY,
    username        TEXT NOT NULL,
    role            TEXT NOT NULL,
    client_ip       TEXT,
    transport       TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    mfa_verified_at TEXT,
    ended_at        TEXT,
    end_reason      TEXT
);

CREATE TABLE IF NOT EXISTS lockouts (
    subject_type    TEXT    NOT NULL CHECK (subject_type IN ('USER', 'IP')),
    subject         TEXT    NOT NULL,
    failed_count    INTEGER NOT NULL DEFAULT 0,
    last_failure_at REAL,
    locked_until    REAL,
    PRIMARY KEY (subject_type, subject)
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    actor       TEXT NOT NULL,
    role        TEXT,
    action      TEXT NOT NULL,
    record_id   TEXT,
    result      TEXT NOT NULL CHECK (result IN ('SUCCESS', 'FAILED', 'DENIED')),
    client_ip   TEXT,
    description TEXT NOT NULL DEFAULT '',
    prev_hmac   TEXT NOT NULL,                   -- hash chain: previous entry
    entry_hmac  TEXT NOT NULL                    -- HMAC-SHA256 of this entry
);
CREATE INDEX IF NOT EXISTS ix_audit_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS ix_audit_actor ON audit_log(actor);

CREATE TABLE IF NOT EXISTS scheduler_runs (
    payroll_month TEXT PRIMARY KEY,              -- YYYY-MM duplicate guard
    trigger_type  TEXT NOT NULL,
    triggered_at  TEXT NOT NULL,
    batch_id      INTEGER REFERENCES payroll_batches(batch_id),
    outcome       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scheduler_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_info (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

TABLES = ("employees", "users", "attendance", "salary_changes", "salary_structures",
          "payroll_batches", "salary_records", "otp_challenges", "sessions", "lockouts",
          "audit_log", "scheduler_runs", "scheduler_state", "schema_info")


def utc_iso(epoch: float | None = None) -> str:
    """ISO-8601 UTC timestamp, e.g. 2026-12-21T09:30:00+00:00."""
    moment = datetime.fromtimestamp(epoch if epoch is not None else time.time(), tz=timezone.utc)
    return moment.isoformat(timespec="seconds")


class Database:
    """Thin wrapper that hands out short-lived, correctly configured connections.

    A new connection per operation keeps the code thread-safe (the server runs
    one thread per client plus the scheduler thread) without sharing SQLite
    handles between threads.
    """

    def __init__(self, path: Path):
        self.path = Path(path)

    def exists(self) -> bool:
        return self.path.exists()

    def _connect(self) -> sqlite3.Connection:
        # isolation_level=None -> we control transactions explicitly.
        conn = sqlite3.connect(str(self.path), timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    def initialise(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
            conn.execute("INSERT OR IGNORE INTO schema_info(key, value) VALUES ('version', ?)",
                         (str(SCHEMA_VERSION),))
        finally:
            conn.close()

    @contextmanager
    def transaction(self):
        """Write transaction: commit on success, roll back on any exception."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")
        finally:
            conn.close()

    @contextmanager
    def read(self):
        """Read-only access (no explicit transaction)."""
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


# ================================================================ users ====
def get_user(conn, username: str):
    return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def get_user_by_employee(conn, employee_id: int):
    return conn.execute("SELECT * FROM users WHERE employee_id = ?", (employee_id,)).fetchone()


def create_user(conn, username: str, password_hash: str, role: str,
                employee_id: int | None, must_change_password: bool, now: str) -> int:
    cursor = conn.execute(
        "INSERT INTO users(username, password_hash, role, employee_id, must_change_password, "
        "created_at, password_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (username, password_hash, role, employee_id, int(must_change_password), now, now))
    return cursor.lastrowid


def list_users(conn):
    return conn.execute(
        "SELECT u.username, u.role, u.is_active, u.must_change_password, u.employee_id, "
        "e.employee_code, e.full_name FROM users u "
        "LEFT JOIN employees e ON e.employee_id = u.employee_id ORDER BY u.username").fetchall()


def set_user_role(conn, username: str, role: str) -> None:
    conn.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))


def set_user_active(conn, username: str, active: bool) -> None:
    conn.execute("UPDATE users SET is_active = ? WHERE username = ?", (int(active), username))


def set_user_password(conn, username: str, password_hash: str, now: str) -> None:
    conn.execute(
        "UPDATE users SET password_hash = ?, must_change_password = 0, password_changed_at = ? "
        "WHERE username = ?", (password_hash, now, username))


def count_active_users_with_role(conn, role: str) -> int:
    return conn.execute("SELECT COUNT(*) FROM users WHERE role = ? AND is_active = 1",
                        (role,)).fetchone()[0]


# ============================================================ employees ====
def insert_employee(conn, full_name: str, department: str, designation: str,
                    email: str | None, join_date: str, now: str) -> int:
    """Insert the row first so the new id can be bound into the AES-GCM AAD.

    The encrypted columns receive a placeholder that is replaced in the same
    transaction by ``set_employee_secret``; the placeholder is never committed.
    """
    cursor = conn.execute(
        "INSERT INTO employees(employee_code, full_name, department, designation, email, "
        "join_date, cnic_enc, bank_account_enc, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 'PENDING', ?, ?)",
        (f"TMP-{time.time_ns()}", full_name, department, designation, email, join_date, now, now))
    employee_id = cursor.lastrowid
    conn.execute("UPDATE employees SET employee_code = ? WHERE employee_id = ?",
                 (f"EMP-{employee_id:04d}", employee_id))
    return employee_id


# Columns an authorised HR user may change. The names are constants defined
# here, never user input, so building the SET clause from them is safe.
_EMPLOYEE_UPDATABLE = ("full_name", "department", "designation", "email", "status",
                       "cnic_enc", "bank_account_enc")


def update_employee(conn, employee_id: int, changes: dict, now: str) -> None:
    columns = [name for name in _EMPLOYEE_UPDATABLE if name in changes]
    if not columns:
        return
    assignments = ", ".join(f"{name} = ?" for name in columns)
    values = [changes[name] for name in columns] + [now, employee_id]
    conn.execute(f"UPDATE employees SET {assignments}, updated_at = ? WHERE employee_id = ?",
                 values)


def get_employee(conn, employee_id: int):
    return conn.execute("SELECT * FROM employees WHERE employee_id = ?",
                        (employee_id,)).fetchone()


def list_employees(conn, active_only: bool = False):
    sql = ("SELECT e.*, (s.employee_id IS NOT NULL) AS has_salary, u.username, u.role "
           "FROM employees e LEFT JOIN salary_structures s ON s.employee_id = e.employee_id "
           "LEFT JOIN users u ON u.employee_id = e.employee_id ")
    if active_only:
        sql += "WHERE e.status = 'ACTIVE' "
    return conn.execute(sql + "ORDER BY e.employee_id").fetchall()


def search_employees(conn, term: str):
    """Secure employee search (the production counterpart of the v2 demo).

    The search term is passed as a bound parameter; LIKE wildcards typed by
    the user are escaped so they are matched literally.
    """
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"
    return conn.execute(
        "SELECT employee_id, employee_code, full_name, department, designation, status "
        "FROM employees WHERE full_name LIKE ? ESCAPE '\\' OR employee_code LIKE ? ESCAPE '\\' "
        "ORDER BY employee_id", (pattern, pattern)).fetchall()


# =========================================================== attendance ====
def upsert_attendance(conn, employee_id: int, work_date: str, status: str,
                      recorded_by: str, now: str) -> str | None:
    """Insert or update one attendance mark; returns the previous status."""
    previous = conn.execute(
        "SELECT status FROM attendance WHERE employee_id = ? AND work_date = ?",
        (employee_id, work_date)).fetchone()
    conn.execute(
        "INSERT INTO attendance(employee_id, work_date, status, recorded_by, recorded_at) "
        "VALUES (?, ?, ?, ?, ?) ON CONFLICT(employee_id, work_date) DO UPDATE SET "
        "status = excluded.status, recorded_by = excluded.recorded_by, "
        "recorded_at = excluded.recorded_at",
        (employee_id, work_date, status, recorded_by, now))
    return previous["status"] if previous else None


def list_attendance(conn, employee_id: int, first_day: str, last_day: str):
    return conn.execute(
        "SELECT work_date, status, recorded_by, recorded_at FROM attendance "
        "WHERE employee_id = ? AND work_date BETWEEN ? AND ? ORDER BY work_date",
        (employee_id, first_day, last_day)).fetchall()


def attendance_counts(conn, employee_id: int, first_day: str, last_day: str) -> dict:
    counts = {"PRESENT": 0, "ABSENT": 0, "LEAVE": 0}
    for row in conn.execute(
            "SELECT status, COUNT(*) AS total FROM attendance "
            "WHERE employee_id = ? AND work_date BETWEEN ? AND ? GROUP BY status",
            (employee_id, first_day, last_day)):
        counts[row["status"]] = row["total"]
    return counts


# =============================================================== salary ====
def get_salary_structure(conn, employee_id: int):
    return conn.execute("SELECT * FROM salary_structures WHERE employee_id = ?",
                        (employee_id,)).fetchone()


def upsert_salary_structure(conn, employee_id: int, gross_enc: str, effective_from: str,
                            change_id: int | None, now: str) -> None:
    conn.execute(
        "INSERT INTO salary_structures(employee_id, gross_salary_enc, effective_from, "
        "approved_change_id, updated_at) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(employee_id) DO UPDATE SET gross_salary_enc = excluded.gross_salary_enc, "
        "effective_from = excluded.effective_from, "
        "approved_change_id = excluded.approved_change_id, updated_at = excluded.updated_at",
        (employee_id, gross_enc, effective_from, change_id, now))


def insert_salary_change(conn, employee_id: int, old_gross_enc: str | None,
                         new_gross_enc: str, reason: str, requested_by: str, now: str) -> int:
    cursor = conn.execute(
        "INSERT INTO salary_changes(employee_id, old_gross_enc, new_gross_enc, reason, "
        "requested_by, requested_at) VALUES (?, ?, ?, ?, ?, ?)",
        (employee_id, old_gross_enc, new_gross_enc, reason, requested_by, now))
    return cursor.lastrowid


def get_salary_change(conn, change_id: int):
    return conn.execute("SELECT * FROM salary_changes WHERE change_id = ?",
                        (change_id,)).fetchone()


def get_pending_salary_change(conn, employee_id: int):
    return conn.execute(
        "SELECT * FROM salary_changes WHERE employee_id = ? AND status = 'PENDING'",
        (employee_id,)).fetchone()


def list_salary_changes(conn, status: str | None = None, limit: int = 100):
    sql = ("SELECT c.*, e.employee_code, e.full_name FROM salary_changes c "
           "JOIN employees e ON e.employee_id = c.employee_id ")
    params: list = []
    if status:
        sql += "WHERE c.status = ? "
        params.append(status)
    params.append(limit)
    return conn.execute(sql + "ORDER BY c.change_id DESC LIMIT ?", params).fetchall()


def decide_salary_change(conn, change_id: int, status: str, decided_by: str,
                         note: str | None, now: str) -> None:
    conn.execute(
        "UPDATE salary_changes SET status = ?, decided_by = ?, decided_at = ?, "
        "decision_note = ? WHERE change_id = ? AND status = 'PENDING'",
        (status, decided_by, now, note, change_id))


# ============================================================== payroll ====
def get_live_batch_for_month(conn, month: str):
    return conn.execute(
        "SELECT * FROM payroll_batches WHERE payroll_month = ? AND status <> 'REJECTED'",
        (month,)).fetchone()


def insert_batch(conn, month: str, prepared_by: str, prepared_via: str, now: str,
                 notes: str | None) -> int:
    cursor = conn.execute(
        "INSERT INTO payroll_batches(payroll_month, prepared_by, prepared_via, prepared_at, "
        "notes) VALUES (?, ?, ?, ?, ?)", (month, prepared_by, prepared_via, now, notes))
    return cursor.lastrowid


def finalise_batch_totals(conn, batch_id: int, employee_count: int, total_net_enc: str,
                          notes: str | None) -> None:
    conn.execute("UPDATE payroll_batches SET employee_count = ?, total_net_enc = ?, notes = ? "
                 "WHERE batch_id = ?", (employee_count, total_net_enc, notes, batch_id))


def get_batch(conn, batch_id: int):
    return conn.execute("SELECT * FROM payroll_batches WHERE batch_id = ?",
                        (batch_id,)).fetchone()


def list_batches(conn, limit: int = 60):
    return conn.execute("SELECT * FROM payroll_batches ORDER BY payroll_month DESC, "
                        "batch_id DESC LIMIT ?", (limit,)).fetchall()


def insert_salary_record(conn, record: dict) -> int:
    cursor = conn.execute(
        "INSERT INTO salary_records(batch_id, employee_id, employee_code, employee_name, "
        "payroll_month, working_days, days_present, days_absent, days_leave, statutory_rate, "
        "gross_salary_enc, absence_deduction_enc, statutory_deduction_enc, net_salary_enc, "
        "record_hmac, created_at) VALUES (:batch_id, :employee_id, :employee_code, "
        ":employee_name, :payroll_month, :working_days, :days_present, :days_absent, "
        ":days_leave, :statutory_rate, :gross_salary_enc, :absence_deduction_enc, "
        ":statutory_deduction_enc, :net_salary_enc, :record_hmac, :created_at)", record)
    return cursor.lastrowid


def list_salary_records(conn, batch_id: int):
    return conn.execute("SELECT * FROM salary_records WHERE batch_id = ? ORDER BY employee_id",
                        (batch_id,)).fetchall()


def get_salary_record(conn, record_id: int):
    return conn.execute("SELECT * FROM salary_records WHERE record_id = ?",
                        (record_id,)).fetchone()


def get_live_record_for_employee(conn, employee_id: int, month: str):
    """The employee's record in the live (non-rejected) batch of a month."""
    return conn.execute(
        "SELECT r.* FROM salary_records r JOIN payroll_batches b ON b.batch_id = r.batch_id "
        "WHERE r.employee_id = ? AND r.payroll_month = ? AND b.status <> 'REJECTED'",
        (employee_id, month)).fetchone()


def list_slip_months_for_employee(conn, employee_id: int):
    return conn.execute(
        "SELECT r.record_id, r.payroll_month, b.batch_id, b.status, b.approved_at "
        "FROM salary_records r JOIN payroll_batches b ON b.batch_id = r.batch_id "
        "WHERE r.employee_id = ? AND b.status <> 'REJECTED' ORDER BY r.payroll_month DESC",
        (employee_id,)).fetchall()


def set_slip_signature(conn, record_id: int, signature: str, now: str) -> None:
    conn.execute("UPDATE salary_records SET slip_signature = ?, signed_at = ? "
                 "WHERE record_id = ?", (signature, now, record_id))


def mark_batch_approved(conn, batch_id: int, approved_by: str, approved_at: str,
                        batch_signature: str, algorithm: str) -> None:
    conn.execute(
        "UPDATE payroll_batches SET status = 'APPROVED', approved_by = ?, approved_at = ?, "
        "batch_signature = ?, signature_algorithm = ? "
        "WHERE batch_id = ? AND status = 'PENDING_FINANCE_APPROVAL'",
        (approved_by, approved_at, batch_signature, algorithm, batch_id))


def mark_batch_rejected(conn, batch_id: int, rejected_by: str, reason: str, now: str) -> None:
    conn.execute(
        "UPDATE payroll_batches SET status = 'REJECTED', rejected_by = ?, rejected_at = ?, "
        "rejection_reason = ? WHERE batch_id = ? AND status = 'PENDING_FINANCE_APPROVAL'",
        (rejected_by, now, reason, batch_id))


# ======================================================== OTP / lockout ====
def invalidate_otp_challenges(conn, username: str, purpose: str) -> None:
    conn.execute("UPDATE otp_challenges SET consumed = 1 "
                 "WHERE username = ? AND purpose = ? AND consumed = 0", (username, purpose))


def insert_otp_challenge(conn, username: str, purpose: str, salt_hex: str, otp_hash: str,
                         issued_at: float, expires_at: float, client_ip: str | None) -> int:
    cursor = conn.execute(
        "INSERT INTO otp_challenges(username, purpose, otp_salt, otp_hash, issued_at, "
        "expires_at, client_ip) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (username, purpose, salt_hex, otp_hash, issued_at, expires_at, client_ip))
    return cursor.lastrowid


def get_otp_challenge(conn, challenge_id: int):
    return conn.execute("SELECT * FROM otp_challenges WHERE challenge_id = ?",
                        (challenge_id,)).fetchone()


def update_otp_challenge(conn, challenge_id: int, attempts: int, consumed: bool) -> None:
    conn.execute("UPDATE otp_challenges SET attempts = ?, consumed = ? WHERE challenge_id = ?",
                 (attempts, int(consumed), challenge_id))


def get_lockout(conn, subject_type: str, subject: str):
    return conn.execute("SELECT * FROM lockouts WHERE subject_type = ? AND subject = ?",
                        (subject_type, subject)).fetchone()


def save_lockout(conn, subject_type: str, subject: str, failed_count: int,
                 last_failure_at: float | None, locked_until: float | None) -> None:
    conn.execute(
        "INSERT INTO lockouts(subject_type, subject, failed_count, last_failure_at, "
        "locked_until) VALUES (?, ?, ?, ?, ?) ON CONFLICT(subject_type, subject) DO UPDATE "
        "SET failed_count = excluded.failed_count, last_failure_at = excluded.last_failure_at, "
        "locked_until = excluded.locked_until",
        (subject_type, subject, failed_count, last_failure_at, locked_until))


def clear_lockout(conn, subject_type: str, subject: str) -> None:
    conn.execute("DELETE FROM lockouts WHERE subject_type = ? AND subject = ?",
                 (subject_type, subject))


# ============================================================= sessions ====
def insert_session(conn, session_id: str, username: str, role: str, client_ip: str | None,
                   transport: str, started_at: str, mfa_verified_at: str | None) -> None:
    conn.execute(
        "INSERT INTO sessions(session_id, username, role, client_ip, transport, started_at, "
        "mfa_verified_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (session_id, username, role, client_ip, transport, started_at, mfa_verified_at))


def end_session(conn, session_id: str, reason: str, now: str) -> None:
    conn.execute("UPDATE sessions SET ended_at = ?, end_reason = ? "
                 "WHERE session_id = ? AND ended_at IS NULL", (now, reason, session_id))


# ============================================================ scheduler ====
def get_scheduler_run(conn, month: str):
    return conn.execute("SELECT * FROM scheduler_runs WHERE payroll_month = ?",
                        (month,)).fetchone()


def insert_scheduler_run(conn, month: str, trigger_type: str, now: str,
                         batch_id: int | None, outcome: str) -> None:
    conn.execute(
        "INSERT INTO scheduler_runs(payroll_month, trigger_type, triggered_at, batch_id, "
        "outcome) VALUES (?, ?, ?, ?, ?)", (month, trigger_type, now, batch_id, outcome))


def list_scheduler_runs(conn, limit: int = 12):
    return conn.execute("SELECT * FROM scheduler_runs ORDER BY payroll_month DESC LIMIT ?",
                        (limit,)).fetchall()


def set_scheduler_state(conn, key: str, value: str, now: str) -> None:
    conn.execute(
        "INSERT INTO scheduler_state(key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
        "updated_at = excluded.updated_at", (key, value, now))


def get_scheduler_state(conn) -> dict:
    return {row["key"]: row["value"]
            for row in conn.execute("SELECT key, value FROM scheduler_state")}


def _main(argv: list[str]) -> int:
    """``python database.py --init`` creates an empty database (no accounts)."""
    from config import load_settings

    if "--init" not in argv:
        print("Usage: python database.py --init")
        return 2
    settings = load_settings()
    settings.ensure_directories()
    Database(settings.db_path).initialise()
    print(f"Database schema ready: {settings.db_path}")
    print("Tables: " + ", ".join(TABLES))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
