"""app.py - wires the server-side services together.

``build_context`` is the one place where the database, key store, audit
logger and services are constructed, so the server, the scheduler command,
the seed script, the demos and the tests all run exactly the same code.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from audit import AuditLogger
from authentication import AuthService
from config import Settings
from database import Database
from errors import AppError
from payroll import PayrollService
from scheduler import PayrollScheduler
from security import KeyStore


@dataclass
class AppContext:
    settings: Settings
    db: Database
    keystore: KeyStore
    audit: AuditLogger
    auth: AuthService
    payroll: PayrollService
    scheduler: PayrollScheduler
    clock: object


def build_context(settings: Settings, *, otp_sender=None, clock=time.time,
                  today_provider=None) -> AppContext:
    """Load keys, open the database and construct every service."""
    db = Database(settings.db_path)
    if not db.exists():
        raise AppError("The database has not been initialised. Run 'python seed_data.py' first.",
                       "NOT_INITIALISED")
    keystore = KeyStore.load(settings)
    audit = AuditLogger(db, keystore.subkey("audit-chain"), clock=clock)
    auth = AuthService(db, keystore, audit, settings, otp_sender=otp_sender, clock=clock)
    payroll = PayrollService(db, keystore, audit, settings, clock=clock)
    scheduler_kwargs = {"clock": clock}
    if today_provider is not None:
        scheduler_kwargs["today_provider"] = today_provider
    scheduler = PayrollScheduler(db, payroll, audit, settings, **scheduler_kwargs)
    return AppContext(settings, db, keystore, audit, auth, payroll, scheduler, clock)
