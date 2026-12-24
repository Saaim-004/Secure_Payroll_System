"""lab.py - an isolated, disposable laboratory used by demo.py and the tests.

``LabEnvironment`` creates a temporary directory with its own database and
keys, seeds the synthetic demo data, starts the REAL ``PayrollServer`` on an
ephemeral loopback port and talks to it with the REAL ``PayrollClient`` over
TCP. The main database under ``data/`` is never touched, so demonstrations
and tests can be repeated as often as needed.

Only two things are replaced so that a script can drive them:

* OTP delivery - codes are captured in memory instead of printed;
* the clock    - so "three minutes later" does not need a real wait.
"""
from __future__ import annotations

import shutil
import tempfile
import time
from datetime import date
from pathlib import Path

from client import PayrollClient, ServerError
from config import ROLE_EMPLOYEE, ROLE_FINANCE, ROLE_HR, Settings
from protocol import MODE_PLAINTEXT, MODE_SECURE
from security import KeyStore, load_public_key
from seed_data import DEMO_PASSWORDS, DEMO_STAFF, previous_month, seed
from server import PayrollServer

EMPLOYEE_USER = "ayesha"
OTHER_EMPLOYEE_USER = "bilal"
HR_USER = "hina.hr"
OTHER_HR_USER = "usman.hr"
FINANCE_USER = "omar.fin"
OTHER_FINANCE_USER = "zainab.fin"
ROLE_OF = {username: role for username, role, *_ in DEMO_STAFF}

LAB_RSA_BITS = 2048   # smaller than the 3072-bit default purely for speed
_key_cache: Path | None = None


def _cached_keys() -> Path:
    """Generate one fresh RSA key set per process and reuse it for every lab."""
    global _key_cache
    if _key_cache is None:
        root = Path(tempfile.mkdtemp(prefix="payroll-lab-keys-"))
        KeyStore.initialise(Settings(root=root, rsa_key_bits=LAB_RSA_BITS))
        _key_cache = root / "keys"
    return _key_cache


def discard_cached_keys() -> None:
    global _key_cache
    if _key_cache is not None:
        shutil.rmtree(_key_cache.parent, ignore_errors=True)
        _key_cache = None


class FakeClock:
    def __init__(self):
        self.offset = 0.0

    def __call__(self) -> float:
        return time.time() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


class OtpInbox:
    """Captures the development OTP delivery channel."""

    def __init__(self):
        self.codes: dict[str, str] = {}
        self.deliveries: list[tuple[str, str]] = []

    def __call__(self, username, otp, purpose, ttl_seconds) -> None:
        self.codes[username] = otp
        self.deliveries.append((username, purpose))

    def latest(self, username: str) -> str:
        return self.codes[username]

    @staticmethod
    def wrong(code: str) -> str:
        return f"{(int(code) + 1) % 1_000_000:06d}"


class LabEnvironment:
    def __init__(self, *, plaintext_lab: bool = False, scheduler: bool = False,
                 today_provider=None, **overrides):
        self.tmp = tempfile.TemporaryDirectory(prefix="payroll-lab-",
                                               ignore_cleanup_errors=True)
        root = Path(self.tmp.name)
        shutil.copytree(_cached_keys(), root / "keys")
        values = dict(root=root, port=0, lab_plaintext_port=0, rsa_key_bits=LAB_RSA_BITS,
                      bcrypt_rounds=4, allow_plaintext_lab=plaintext_lab,
                      scheduler_enabled=scheduler, scheduler_interval_seconds=0.2)
        values.update(overrides)
        self.settings = Settings(**values)
        self.clock = FakeClock()
        self.inbox = OtpInbox()
        self.today = date.today()
        self.current_month = self.today.strftime("%Y-%m")
        self.free_month = previous_month(self.current_month, 1)      # no batch yet
        self.signed_month = previous_month(self.current_month, 2)    # approved by seed
        self.seed_summary = seed(self.settings, verbose=False, today=self.today)
        self._today_provider = today_provider
        self._clients: list[PayrollClient] = []
        self.start_server()

    def start_server(self) -> None:
        """Start (or, after ``stop_server``, restart) the server process logic."""
        self.server = PayrollServer(self.settings, otp_sender=self.inbox, clock=self.clock,
                                    today_provider=self._today_provider)
        self.server.start()
        self.ctx = self.server.ctx

    def stop_server(self) -> None:
        for client in self._clients:
            client.close()
        self._clients.clear()
        self.server.shutdown()

    # ---- clients ---------------------------------------------------------------
    def connect(self, mode: str = MODE_SECURE) -> PayrollClient:
        keys = self.settings.public_keys_dir
        client = PayrollClient(
            "127.0.0.1", self.server.port if mode == MODE_SECURE else self.server.lab_port,
            mode=mode,
            transport_public_key=load_public_key(keys / "transport_public.pem"),
            signing_public_key=load_public_key(keys / "signing_public.pem"), timeout=10)
        client.connect()
        self._clients.append(client)
        return client

    def login(self, username: str, password: str | None = None,
              mode: str = MODE_SECURE) -> PayrollClient:
        """Return a fully authenticated client (password, plus OTP if required)."""
        client = self.connect(mode)
        result = client.login(username, password or DEMO_PASSWORDS[ROLE_OF[username]])
        if result["status"] == "OTP_REQUIRED":
            result = client.verify_otp(self.inbox.latest(username))
        assert result["status"] == "AUTHENTICATED", result
        return client

    def step_up(self, client: PayrollClient, username: str, purpose: str) -> None:
        client.request("step_up_begin", password=DEMO_PASSWORDS[ROLE_OF[username]],
                       purpose=purpose)
        client.request("step_up_verify", otp=self.inbox.latest(username))

    def prepare_and_approve(self, month: str) -> int:
        """Run the normal HR -> Finance workflow for ``month``; return batch id."""
        hr = self.login(HR_USER)
        batch_id = hr.request("prepare_payroll", month=month)["batch_id"]
        finance = self.login(FINANCE_USER)
        self.step_up(finance, FINANCE_USER, f"approve_payroll:{batch_id}")
        finance.request("approve_payroll", batch_id=batch_id)
        return batch_id

    # ---- direct database access (plays the "insider with DB access") -----------
    def sql(self, statement: str, params: tuple = ()) -> list:
        with self.ctx.db.transaction() as conn:
            return conn.execute(statement, params).fetchall()

    def audit_actions(self, action: str | None = None, result: str | None = None) -> list:
        return self.ctx.audit.query(limit=500, action=action, result=result)

    def employee_id(self, username: str) -> int:
        return self.sql("SELECT employee_id FROM users WHERE username = ?", (username,))[0][0]

    def stop(self) -> None:
        self.stop_server()
        self.tmp.cleanup()
