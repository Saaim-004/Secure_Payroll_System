"""lab_db_tool.py - direct SQLite access for the tampering demonstrations.

This tool plays the "insider with database access" from the proposal's
problem statement. It opens ``data/payroll.db`` directly, WITHOUT going
through the server, and holds no cryptographic keys - exactly the position
of someone who can edit the database file but cannot forge AES-GCM tokens,
HMACs or RSA signatures.

    python lab_db_tool.py tables
    python lab_db_tool.py show salary_records            raw rows, as stored
    python lab_db_tool.py show employees --limit 3
    python lab_db_tool.py sql "UPDATE salary_records SET days_absent = days_absent + 5 WHERE record_id = 1"
    python lab_db_tool.py backup                         before a tampering demo
    python lab_db_tool.py restore                        undo the tampering

Laboratory use only. It never prints or needs any key material.
"""
from __future__ import annotations

import argparse
import sqlite3
import sys

from config import load_settings

BACKUP_NAME = "payroll.backup.db"


def _connect(path) -> sqlite3.Connection:
    if not path.exists():
        raise SystemExit(f"Database not found: {path}\nRun 'python seed_data.py' first.")
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def _print_rows(rows: list, width: int) -> None:
    if not rows:
        print("(no rows)")
        return
    for row in rows:
        print("-" * 60)
        for key in row.keys():
            value = "NULL" if row[key] is None else str(row[key])
            if len(value) > width:
                value = value[:width] + "..."
            print(f"  {key:<26} {value}")
    print("-" * 60)
    print(f"{len(rows)} row(s)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Direct SQLite access for the tampering demonstrations (lab only)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("tables", help="list tables with row counts")
    show = sub.add_parser("show", help="print raw rows of a table exactly as stored")
    show.add_argument("table")
    show.add_argument("--limit", type=int, default=5)
    show.add_argument("--width", type=int, default=70, help="truncate long values")
    run = sub.add_parser("sql", help="execute one SQL statement directly (the 'insider')")
    run.add_argument("statement")
    sub.add_parser("backup", help="save a copy of the database before tampering")
    sub.add_parser("restore", help="restore the copy made by 'backup'")
    args = parser.parse_args(argv)

    settings = load_settings()
    backup_path = settings.data_dir / BACKUP_NAME
    conn = _connect(settings.db_path)
    try:
        if args.command == "tables":
            names = [row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            for name in names:
                count = conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
                print(f"  {name:<20} {count:>6} row(s)")
        elif args.command == "show":
            known = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            if args.table not in known:
                print(f"Unknown table '{args.table}'. Use: python lab_db_tool.py tables")
                return 2
            _print_rows(conn.execute(f'SELECT * FROM "{args.table}" LIMIT ?',
                                     (max(1, args.limit),)).fetchall(), args.width)
        elif args.command == "sql":
            print("[insider] executing directly on the database file, bypassing the server:")
            print(f"  {args.statement}")
            try:
                cursor = conn.execute(args.statement)
                rows = cursor.fetchall()
                conn.commit()
            except sqlite3.Error as exc:
                print(f"SQLite refused the statement: {exc}")
                return 1
            if rows:
                _print_rows(rows, 70)
            else:
                print(f"OK - {cursor.rowcount} row(s) changed.")
        elif args.command == "backup":
            target = sqlite3.connect(str(backup_path))
            with target:
                conn.backup(target)
            target.close()
            print(f"Backup written to {backup_path}")
        elif args.command == "restore":
            if not backup_path.exists():
                print("No backup found. Run 'python lab_db_tool.py backup' first.")
                return 1
            source = sqlite3.connect(str(backup_path))
            with conn:
                source.backup(conn)
            source.close()
            print("Database restored from the backup.")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
