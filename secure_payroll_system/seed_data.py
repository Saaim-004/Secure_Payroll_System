"""seed_data.py - initialise the database, generate keys and load demo data.

    python seed_data.py            create keys + database + demo data (first run)
    python seed_data.py --reset    delete the laboratory database and keys, then re-create

Everything created here is SYNTHETIC. Names, CNIC numbers and bank accounts
are invented for the laboratory (CNICs start with the non-existent prefix
00000 and accounts use the made-up bank code LABS). No real personal data of
any group member is used.

The script runs on the server machine and uses the same service classes as
the server, so seeded data is encrypted, HMAC-protected and signed exactly
like data created through the application.
"""
from __future__ import annotations

import argparse
import random
import shutil
import sys
from datetime import date, timedelta
from decimal import Decimal

import database as dbm
from app import build_context
from audit import RESULT_SUCCESS
from config import ROLE_EMPLOYEE, ROLE_FINANCE, ROLE_HR, Settings, load_settings
from database import Database
from payroll import is_working_day, month_range
from security import KeyStore, field_aad, hash_password

# Demonstration passwords (documented in README). Disposable lab credentials.
DEMO_PASSWORDS = {
    ROLE_EMPLOYEE: "Employee@2026",
    ROLE_HR: "HrOfficer@2026",
    ROLE_FINANCE: "Finance@2026",
}

# (username, role, full name, department, designation, gross salary, join date)
DEMO_STAFF = [
    ("ayesha", ROLE_EMPLOYEE, "Ayesha Khan", "Engineering", "Software Engineer",
     "185000.00", "2023-03-01"),
    ("bilal", ROLE_EMPLOYEE, "Bilal Ahmed", "Engineering", "QA Analyst",
     "120000.00", "2024-01-15"),
    ("sara", ROLE_EMPLOYEE, "Sara Malik", "Operations", "Operations Officer",
     "95000.00", "2024-07-01"),
    ("kamran", ROLE_EMPLOYEE, "Kamran Sheikh", "Sales", "Account Manager",
     "110000.00", "2022-11-10"),
    ("nadia", ROLE_EMPLOYEE, "Nadia Farooq", "Support", "Support Specialist",
     "78000.00", "2025-02-03"),
    ("tariq", ROLE_EMPLOYEE, "Tariq Mehmood", "Operations", "Logistics Coordinator",
     "88000.00", "2025-06-16"),
    ("hina.hr", ROLE_HR, "Hina Raza", "Human Resources", "HR Manager",
     "160000.00", "2022-05-02"),
    ("usman.hr", ROLE_HR, "Usman Tariq", "Human Resources", "HR Officer",
     "105000.00", "2024-09-09"),
    ("omar.fin", ROLE_FINANCE, "Omar Siddiqui", "Finance", "Finance Controller",
     "210000.00", "2021-08-23"),
    ("zainab.fin", ROLE_FINANCE, "Zainab Hussain", "Finance", "Finance Officer",
     "140000.00", "2023-10-02"),
]

SEED_HR = "hina.hr"
SEED_FINANCE = "omar.fin"


def previous_month(month: str, steps: int = 1) -> str:
    year, mon = int(month[:4]), int(month[5:7])
    for _ in range(steps):
        year, mon = (year - 1, 12) if mon == 1 else (year, mon - 1)
    return f"{year:04d}-{mon:02d}"


def _reset(settings: Settings) -> None:
    """Remove laboratory state: database files, the SQLi lab database and keys."""
    for path in (settings.db_path, settings.db_path.with_name(settings.db_path.name + "-wal"),
                 settings.db_path.with_name(settings.db_path.name + "-shm"),
                 settings.lab_db_path):
        if path.exists():
            path.unlink()
    for directory in (settings.private_keys_dir, settings.public_keys_dir,
                      settings.wrapped_keys_dir):
        if directory.exists():
            shutil.rmtree(directory)


def _seed_attendance(conn, employee_ids: list[int], months: list[str], today: date,
                     recorded_by: str, now: str) -> int:
    """Deterministic synthetic attendance (fixed seed, not security relevant)."""
    rng = random.Random(2026)
    marks = 0
    for month in months:
        first, last = month_range(month)
        day = first
        while day <= min(last, today):
            if is_working_day(day):
                for employee_id in employee_ids:
                    roll = rng.random()
                    status = "ABSENT" if roll < 0.04 else "LEAVE" if roll < 0.07 else "PRESENT"
                    dbm.upsert_attendance(conn, employee_id, day.isoformat(), status,
                                          recorded_by, now)
                    marks += 1
            day += timedelta(days=1)
    return marks


def seed(settings: Settings, *, reset: bool = False, today: date | None = None,
         verbose: bool = True) -> dict:
    """Create keys, schema and demo data. Returns a summary dictionary."""
    def say(message: str) -> None:
        if verbose:
            print(message, flush=True)

    today = today or date.today()
    if reset:
        _reset(settings)
        say("Existing laboratory database and keys removed.")
    settings.ensure_directories()

    created_keys = KeyStore.initialise(settings)
    say(f"Cryptographic keys: {'generated (RSA-' + str(settings.rsa_key_bits) + ')' if created_keys else 'already present'}")
    db = Database(settings.db_path)
    db.initialise()
    say(f"Database schema ready: {settings.db_path}")

    with db.read() as conn:
        existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing_users:
        say(f"Database already contains {existing_users} user(s); nothing was changed.")
        say("Use 'python seed_data.py --reset' to rebuild the laboratory from scratch.")
        return {"seeded": False, "users": existing_users}

    ctx = build_context(settings, otp_sender=lambda *args: None)
    now = dbm.utc_iso()
    current = today.strftime("%Y-%m")
    months = [previous_month(current, 2), previous_month(current, 1), current]

    say("Hashing demo passwords with bcrypt and encrypting identity fields...")
    employee_ids: list[int] = []
    with db.transaction() as conn:
        for index, (username, role, name, department, designation, gross,
                    join_date) in enumerate(DEMO_STAFF, start=1):
            employee_id = dbm.insert_employee(
                conn, name, department, designation,
                f"{username.replace('.', '_')}@payroll-lab.example", join_date, now)
            cnic = f"00000-{1000000 + index:07d}-{index % 10}"
            bank = f"PK00LABS{index:016d}"
            dbm.update_employee(conn, employee_id, {
                "cnic_enc": ctx.keystore.encrypt_field(
                    cnic, field_aad("employees", "cnic", employee_id)),
                "bank_account_enc": ctx.keystore.encrypt_field(
                    bank, field_aad("employees", "bank_account", employee_id)),
            }, now)
            dbm.create_user(conn, username,
                            hash_password(DEMO_PASSWORDS[role], settings.bcrypt_rounds),
                            role, employee_id, False, now)
            # Seed salaries as already-approved change records (HR proposed,
            # Finance approved) so the salary history is complete.
            amount = Decimal(gross)
            change_id = dbm.insert_salary_change(
                conn, employee_id, None,
                ctx.payroll.encrypt_amount("salary_changes", "new_gross", amount, employee_id),
                "Initial salary (seed data)", SEED_HR, now)
            dbm.decide_salary_change(conn, change_id, "APPROVED", SEED_FINANCE,
                                     "Seed data", now)
            dbm.upsert_salary_structure(
                conn, employee_id,
                ctx.payroll.encrypt_amount("salary_structures", "gross_salary", amount,
                                           employee_id),
                join_date, change_id, now)
            employee_ids.append(employee_id)
        marks = _seed_attendance(conn, employee_ids, months, today, SEED_HR, now)
        # One open request so Finance has something to decide in the demo.
        pending_employee = employee_ids[5]
        old = Decimal(DEMO_STAFF[5][5])
        pending_change = dbm.insert_salary_change(
            conn, pending_employee,
            ctx.payroll.encrypt_amount("salary_changes", "old_gross", old, pending_employee),
            ctx.payroll.encrypt_amount("salary_changes", "new_gross", Decimal("96000.00"),
                                       pending_employee),
            "Annual increment (demo request awaiting Finance)", SEED_HR, now)
        ctx.audit.log(actor="SEED", role="SYSTEM", action="SEED_DATA", result=RESULT_SUCCESS,
                      conn=conn,
                      description=f"{len(DEMO_STAFF)} synthetic employees and accounts, "
                                  f"{marks} attendance marks created by seed_data.py")

    # A complete, approved and signed payroll for two months ago, so employees
    # can view and verify a signed salary slip immediately after installation.
    say(f"Preparing and signing the {months[0]} payroll (seed)...")
    batch = ctx.payroll.prepare_batch(months[0], actor=SEED_HR, role=ROLE_HR, via="MANUAL")
    approval = ctx.payroll.approve_batch(batch["batch_id"], approver=SEED_FINANCE,
                                         role=ROLE_FINANCE, client_ip=None,
                                         authorisation="seed_data.py on the server console "
                                                       "(not an interactive approval)")

    summary = {
        "seeded": True, "users": len(DEMO_STAFF), "employees": len(employee_ids),
        "attendance_marks": marks, "months_with_attendance": months,
        "approved_batch_month": months[0], "approved_batch_id": approval["batch_id"],
        "pending_salary_change_id": pending_change,
        "signing_key_fingerprint": ctx.keystore.signing_fingerprint,
    }
    say("")
    say("Seed complete.")
    say(f"  Employees / accounts : {len(employee_ids)}")
    say(f"  Attendance marks     : {marks}  (months {', '.join(months)})")
    say(f"  Signed payroll       : {months[0]} (batch #{approval['batch_id']}, APPROVED)")
    say(f"  Free for HR demo     : {months[1]} (no batch yet)")
    say(f"  Scheduler month      : {months[2]} (prepared automatically on day "
        f"{settings.payroll_day})")
    say(f"  Signing key          : {ctx.keystore.signing_fingerprint}")
    say("")
    say("Demonstration accounts (synthetic, laboratory use only):")
    say(f"  {'username':<12} {'role':<9} password")
    for username, role, *_rest in DEMO_STAFF:
        say(f"  {username:<12} {role:<9} {DEMO_PASSWORDS[role]}")
    say("")
    say("Next: python server.py     (then, in a second terminal)  python client.py")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Initialise the Secure Payroll System lab")
    parser.add_argument("--reset", action="store_true",
                        help="delete the existing lab database and keys first")
    parser.add_argument("--yes", action="store_true", help="do not ask before --reset")
    args = parser.parse_args(argv)
    settings = load_settings()
    if args.reset and not args.yes and settings.db_path.exists():
        answer = input("This deletes the laboratory database AND keys. Type RESET to continue: ")
        if answer.strip() != "RESET":
            print("Cancelled.")
            return 1
    try:
        seed(settings, reset=args.reset)
    except Exception as exc:
        print(f"Seeding failed: {type(exc).__name__}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
