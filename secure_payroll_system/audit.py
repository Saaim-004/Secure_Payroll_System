"""audit.py - tamper-evident audit logging.

Every security-relevant event (allowed, failed or denied) becomes one row in
``audit_log``. Each row stores an HMAC-SHA256 that covers its own content and
the HMAC of the previous row, forming a hash chain: deleting, inserting or
editing a row breaks the chain and is reported by ``verify_chain``. The chain
key is derived from the integrity key, which is not stored in the database.

Callers must never pass passwords, OTPs, keys or decrypted CNIC / bank /
salary values in ``description`` - only identifiers and outcomes.
"""
from __future__ import annotations

import logging
import time

from database import utc_iso
from security import canonical_json, constant_time_equal, hmac_sha256_hex

RESULT_SUCCESS = "SUCCESS"
RESULT_FAILED = "FAILED"
RESULT_DENIED = "DENIED"
GENESIS = "GENESIS"
_MAX_DESCRIPTION = 500

_mirror = logging.getLogger("payroll.audit")


def _clean(text) -> str:
    """Strip control characters so a log entry cannot forge extra lines."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return cleaned[:_MAX_DESCRIPTION]


class AuditLogger:
    def __init__(self, db, chain_key: bytes, clock=time.time):
        self._db = db
        self._key = chain_key
        self._clock = clock

    def _entry_hmac(self, prev_hmac: str, entry: dict) -> str:
        return hmac_sha256_hex(self._key, canonical_json({"prev": prev_hmac, **entry}))

    def log(self, *, actor: str | None, role: str | None, action: str, result: str,
            record_id=None, client_ip: str | None = None, description: str = "",
            conn=None) -> None:
        """Append one entry.

        Pass ``conn`` to write inside the caller's transaction (the entry is
        then committed or rolled back together with the business change).
        Without ``conn`` the entry is committed on its own, which is what
        denied and failed operations need.
        """
        entry = {
            "timestamp": utc_iso(self._clock()),
            "actor": _clean(actor or "anonymous")[:64],
            "role": role,
            "action": action,
            "record_id": None if record_id is None else _clean(record_id)[:64],
            "result": result,
            "client_ip": client_ip,
            "description": _clean(description),
        }
        if conn is None:
            with self._db.transaction() as own:
                self._insert(own, entry)
        else:
            self._insert(conn, entry)
        _mirror.info("%s | %s | %s | %s | %s | %s", entry["actor"], entry["role"] or "-",
                     entry["action"], entry["result"], entry["record_id"] or "-",
                     entry["description"])

    def _insert(self, conn, entry: dict) -> None:
        # Runs inside BEGIN IMMEDIATE, so no other writer can append between
        # reading the previous HMAC and inserting the new row.
        last = conn.execute(
            "SELECT entry_hmac FROM audit_log ORDER BY audit_id DESC LIMIT 1").fetchone()
        prev_hmac = last["entry_hmac"] if last else GENESIS
        conn.execute(
            "INSERT INTO audit_log(timestamp, actor, role, action, record_id, result, "
            "client_ip, description, prev_hmac, entry_hmac) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (entry["timestamp"], entry["actor"], entry["role"], entry["action"],
             entry["record_id"], entry["result"], entry["client_ip"], entry["description"],
             prev_hmac, self._entry_hmac(prev_hmac, entry)))

    def query(self, *, limit: int = 50, actor: str | None = None, action: str | None = None,
              result: str | None = None) -> list[dict]:
        clauses, params = [], []
        for column, value in (("actor", actor), ("action", action), ("result", result)):
            if value:
                clauses.append(f"{column} = ?")   # column names are constants
                params.append(value)
        where = ("WHERE " + " AND ".join(clauses) + " ") if clauses else ""
        params.append(limit)
        with self._db.read() as conn:
            rows = conn.execute(
                "SELECT audit_id, timestamp, actor, role, action, record_id, result, client_ip, "
                f"description FROM audit_log {where}ORDER BY audit_id DESC LIMIT ?",
                params).fetchall()
        return [dict(row) for row in rows]

    def verify_chain(self) -> dict:
        """Recompute the whole chain; report the first broken entry, if any."""
        prev_hmac = GENESIS
        checked = 0
        with self._db.read() as conn:
            for row in conn.execute("SELECT * FROM audit_log ORDER BY audit_id"):
                entry = {key: row[key] for key in ("timestamp", "actor", "role", "action",
                                                   "record_id", "result", "client_ip",
                                                   "description")}
                expected = self._entry_hmac(prev_hmac, entry)
                if row["prev_hmac"] != prev_hmac or not constant_time_equal(
                        expected, row["entry_hmac"]):
                    return {"valid": False, "entries_checked": checked,
                            "first_invalid_audit_id": row["audit_id"]}
                prev_hmac = row["entry_hmac"]
                checked += 1
        return {"valid": True, "entries_checked": checked, "first_invalid_audit_id": None}
