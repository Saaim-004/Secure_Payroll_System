"""sqli_demo.py - SQL injection laboratory: v1_vulnerable versus v2_secure.

    python sqli_demo.py

    *************************************************************************
    *  INTENTIONALLY VULNERABLE LABORATORY CODE.                             *
    *  ``v1_vulnerable`` and ``v1_vulnerable_login`` build SQL by joining    *
    *  strings ON PURPOSE to demonstrate the attack named in the proposal.   *
    *  They are isolated from the payroll application:                       *
    *    - they are not imported by the server, client or any handler;       *
    *    - they refuse to run on anything except the dedicated laboratory    *
    *      database ``data/lab/sqli_lab.db``;                                *
    *    - that database holds synthetic rows only.                          *
    *  The real application uses parameterised queries everywhere            *
    *  (see ``database.py``), exactly like ``v2_secure`` below.              *
    *************************************************************************

Why v1 is vulnerable: the user's text becomes part of the SQL *code*. A quote
character ends the string literal early and everything after it is executed
as SQL. Why v2 is safe: the SQL text is fixed and the user's text travels
separately as a bound parameter, so the database always treats it as *data*.

Scope note: the proposal's text mentions both an employee search and a login
function in v1/v2 form. Both pairs are provided here; neither vulnerable
function is ever used for real authentication or payroll work.
"""
from __future__ import annotations

import hashlib
import hmac
import sqlite3
import sys
from pathlib import Path

LAB_MARKER = "SQL-INJECTION-LAB"

# Synthetic laboratory data: (code, name, department, monthly salary, owner login)
LAB_EMPLOYEES = [
    ("LAB-001", "Ayesha Khan", "Engineering", 185000, "lab_ayesha"),
    ("LAB-002", "Bilal Ahmed", "Engineering", 120000, "lab_bilal"),
    ("LAB-003", "Sara Malik", "Operations", 95000, "lab_sara"),
    ("LAB-004", "Kamran Sheikh", "Sales", 110000, "lab_kamran"),
    ("LAB-005", "Hina Raza", "Human Resources", 160000, "lab_hina"),
    ("LAB-006", "Omar Siddiqui", "Finance", 210000, "lab_omar"),
]
LAB_USERS = [   # disposable lab credentials
    ("lab_ayesha", "lab-pass-ayesha", "EMPLOYEE"),
    ("lab_bilal", "lab-pass-bilal", "EMPLOYEE"),
    ("lab_omar", "lab-pass-omar", "FINANCE"),
]

# Classic payloads used in the demonstration.
PAYLOAD_TAUTOLOGY = "' OR '1'='1' --"
PAYLOAD_UNION = "zzz' UNION SELECT username, password_sha256, role, 0 FROM lab_users --"
PAYLOAD_LOGIN_BYPASS = "lab_omar' --"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def create_lab_database(path: Path) -> sqlite3.Connection:
    """(Re)create the isolated laboratory database with synthetic rows."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    conn.executescript("""
        CREATE TABLE lab_marker (marker TEXT PRIMARY KEY);
        CREATE TABLE lab_employees (
            employee_code  TEXT PRIMARY KEY,
            full_name      TEXT NOT NULL,
            department     TEXT NOT NULL,
            salary         INTEGER NOT NULL,
            owner_username TEXT NOT NULL
        );
        CREATE TABLE lab_users (
            username        TEXT PRIMARY KEY,
            password_sha256 TEXT NOT NULL,   -- lab only; the real system uses bcrypt
            role            TEXT NOT NULL
        );
    """)
    conn.execute("INSERT INTO lab_marker VALUES (?)", (LAB_MARKER,))
    conn.executemany("INSERT INTO lab_employees VALUES (?, ?, ?, ?, ?)", LAB_EMPLOYEES)
    conn.executemany("INSERT INTO lab_users VALUES (?, ?, ?)",
                     [(u, _sha256(p), r) for u, p, r in LAB_USERS])
    conn.commit()
    return conn


def _require_lab_database(conn: sqlite3.Connection) -> None:
    """Safety interlock: the vulnerable code runs only on the lab database."""
    try:
        marker = conn.execute("SELECT marker FROM lab_marker").fetchone()
        payroll_tables = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' "
            "AND name IN ('users', 'employees', 'salary_records')").fetchone()[0]
    except sqlite3.Error as exc:
        raise RuntimeError("v1_vulnerable may only run on the SQL injection lab "
                           "database.") from exc
    if marker is None or marker[0] != LAB_MARKER or payroll_tables:
        raise RuntimeError("v1_vulnerable may only run on the SQL injection lab database.")


# ------------------------------------------------------- employee search ----
def v1_vulnerable(conn: sqlite3.Connection, logged_in_user: str,
                  search_term: str) -> tuple[list, str]:
    """INTENTIONALLY VULNERABLE - laboratory demonstration only.

    Intended behaviour: an employee searches their OWN record by name.
    Flaw: the query is assembled by string concatenation, so ``search_term``
    can change the meaning of the SQL statement.
    """
    _require_lab_database(conn)
    query = ("SELECT employee_code, full_name, department, salary FROM lab_employees "
             "WHERE owner_username = '" + logged_in_user + "' "
             "AND full_name LIKE '%" + search_term + "%'")        # <-- the vulnerability
    return conn.execute(query).fetchall(), query


def v2_secure(conn: sqlite3.Connection, logged_in_user: str,
              search_term: str) -> tuple[list, str]:
    """Secure version: fixed SQL text + bound parameters (SQLite ``?``)."""
    query = ("SELECT employee_code, full_name, department, salary FROM lab_employees "
             "WHERE owner_username = ? AND full_name LIKE ? ESCAPE '\\'")
    escaped = (search_term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
    return conn.execute(query, (logged_in_user, f"%{escaped}%")).fetchall(), query


# ----------------------------------------------------------------- login ----
def v1_vulnerable_login(conn: sqlite3.Connection, username: str,
                        password: str) -> tuple[tuple | None, str]:
    """INTENTIONALLY VULNERABLE - laboratory demonstration only. Never used
    for real authentication (the server uses ``authentication.py``)."""
    _require_lab_database(conn)
    query = ("SELECT username, role FROM lab_users WHERE username = '" + username + "' "
             "AND password_sha256 = '" + _sha256(password) + "'")  # <-- the vulnerability
    return conn.execute(query).fetchone(), query


def v2_secure_login(conn: sqlite3.Connection, username: str,
                    password: str) -> tuple[tuple | None, str]:
    """Secure version: parameterised lookup, comparison done in Python."""
    query = "SELECT username, role, password_sha256 FROM lab_users WHERE username = ?"
    row = conn.execute(query, (username,)).fetchone()
    if row is None or not hmac.compare_digest(row[2], _sha256(password)):
        return None, query
    return (row[0], row[1]), query


# ---------------------------------------------------------- demonstration ----
def run_demo(lab_db_path: Path, out=print) -> dict:
    """Run both versions with the same inputs; return counts for the tests."""
    conn = create_lab_database(lab_db_path)
    user = "lab_ayesha"
    results: dict = {}

    def show(rows) -> None:
        if not rows:
            out("      (no rows returned)")
        for row in rows:
            out("      " + " | ".join(str(cell) for cell in row))

    try:
        out("SQL INJECTION LABORATORY - synthetic data, isolated database")
        try:
            shown = Path(lab_db_path).resolve().relative_to(Path(__file__).resolve().parent)
        except ValueError:
            shown = Path(lab_db_path).name
        out(f"Database: {shown.as_posix() if isinstance(shown, Path) else shown}")
        out(f"Scenario: '{user}' (role EMPLOYEE) may search only her own record.")
        out(f"The table holds {len(LAB_EMPLOYEES)} employees.")
        out("")
        cases = [("normal search", "Ayesha"), ("tautology injection", PAYLOAD_TAUTOLOGY),
                 ("UNION injection (dump lab_users)", PAYLOAD_UNION)]
        for label, term in cases:
            out("-" * 74)
            out(f"INPUT ({label}): {term}")
            rows, query = v1_vulnerable(conn, user, term)
            out("  [v1_vulnerable] SQL sent to the database:")
            out(f"      {query}")
            out(f"  [v1_vulnerable] rows returned: {len(rows)}")
            show(rows)
            results[f"v1:{label}"] = len(rows)
            rows, query = v2_secure(conn, user, term)
            out("  [v2_secure]     SQL sent to the database (input is a bound parameter):")
            out(f"      {query}")
            out(f"  [v2_secure]     rows returned: {len(rows)}")
            show(rows)
            results[f"v2:{label}"] = len(rows)

        out("-" * 74)
        out(f"LOGIN BYPASS: username = {PAYLOAD_LOGIN_BYPASS!r}, password = 'anything'")
        account, query = v1_vulnerable_login(conn, PAYLOAD_LOGIN_BYPASS, "anything")
        out(f"  [v1_vulnerable_login] SQL: {query}")
        out(f"  [v1_vulnerable_login] result: "
            f"{'LOGGED IN as ' + account[0] + ' (' + account[1] + ') WITHOUT the password' if account else 'rejected'}")
        results["v1:login bypass"] = account is not None
        account, query = v2_secure_login(conn, PAYLOAD_LOGIN_BYPASS, "anything")
        out(f"  [v2_secure_login]     SQL: {query}")
        out(f"  [v2_secure_login]     result: {'LOGGED IN' if account else 'rejected'}")
        results["v2:login bypass"] = account is not None
        account, _ = v2_secure_login(conn, "lab_omar", "lab-pass-omar")
        out(f"  [v2_secure_login]     correct credentials still work: "
            f"{'yes' if account else 'no'}")
        results["v2:valid login"] = account is not None

        out("-" * 74)
        out("CONCLUSION")
        out(f"  v1_vulnerable : the tautology returned {results['v1:tautology injection']} of "
            f"{len(LAB_EMPLOYEES)} salary rows to a user entitled to 1, the UNION payload")
        out("                  leaked the lab credential table, and the login was bypassed.")
        out("  v2_secure     : the same inputs returned 0 rows and the login was rejected,")
        out("                  because bound parameters are never interpreted as SQL.")
    finally:
        conn.close()
    return results


def main() -> int:
    from config import load_settings

    run_demo(load_settings().lab_db_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
