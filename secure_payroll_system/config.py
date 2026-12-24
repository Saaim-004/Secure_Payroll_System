"""config.py - central, immutable configuration for the Secure Payroll System.

Every tunable value lives here so that security parameters (key sizes, OTP
lifetime, lockout thresholds, lab deduction rates) are documented in one place
and can be overridden through environment variables or, in tests, through
``Settings.with_overrides``. Nothing in this file is a secret: cryptographic
keys are generated at initialisation time and stored under ``keys/``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent

APP_NAME = "Secure Payroll System"
APP_VERSION = "1.0.0"

# ---------------------------------------------------------------- roles ----
ROLE_EMPLOYEE = "EMPLOYEE"
ROLE_HR = "HR"
ROLE_FINANCE = "FINANCE"  # the proposal's "Admin / Finance" role
ROLES = (ROLE_EMPLOYEE, ROLE_HR, ROLE_FINANCE)
# Roles that must pass the OTP second factor before any payroll action.
MFA_ROLES = frozenset({ROLE_HR, ROLE_FINANCE})

# ------------------------------------------------------- payroll status ----
STATUS_PENDING = "PENDING_FINANCE_APPROVAL"
STATUS_APPROVED = "APPROVED"
STATUS_REJECTED = "REJECTED"


@dataclass(frozen=True)
class Settings:
    """Runtime settings. ``root`` is the directory holding data/keys/logs."""

    root: Path = PROJECT_ROOT

    # --- network -----------------------------------------------------------
    host: str = "127.0.0.1"          # loopback only by default (hardened)
    port: int = 5050                 # encrypted application port
    lab_plaintext_port: int = 5051   # opened ONLY with --lab-insecure
    allow_plaintext_lab: bool = False
    max_frame_bytes: int = 1_048_576
    max_connections: int = 50
    handshake_timeout_seconds: float = 10.0
    session_idle_timeout_seconds: float = 900.0

    # --- cryptography ------------------------------------------------------
    rsa_key_bits: int = 3072
    bcrypt_rounds: int = 12
    key_passphrase: str | None = None   # PAYROLL_KEY_PASSPHRASE

    # --- authentication ----------------------------------------------------
    otp_digits: int = 6
    otp_ttl_seconds: int = 180           # proposal: valid for 3 minutes
    otp_max_attempts: int = 3
    max_failed_attempts: int = 3         # proposal: 3-attempt lockout
    lockout_cooldown_seconds: int = 300
    ip_max_failed_attempts: int = 10     # per-IP rate limit (all users)
    ip_lockout_cooldown_seconds: int = 120
    step_up_ttl_seconds: int = 180
    min_password_length: int = 10

    # --- payroll -----------------------------------------------------------
    payroll_day: int = 23                # proposal: 23rd of each month
    scheduler_enabled: bool = True
    scheduler_interval_seconds: float = 30.0
    # LABORATORY RATES ONLY. These are fixed demonstration figures and do
    # NOT represent Pakistani income-tax or EOBI rules.
    lab_income_tax_rate: Decimal = Decimal("0.05")
    lab_pension_rate: Decimal = Decimal("0.01")

    # ----------------------------------------------------------- paths -----
    @property
    def data_dir(self) -> Path:
        return self.root / "data"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "payroll.db"

    @property
    def lab_db_path(self) -> Path:
        """Isolated database used only by the SQL injection laboratory."""
        return self.data_dir / "lab" / "sqli_lab.db"

    @property
    def keys_dir(self) -> Path:
        return self.root / "keys"

    @property
    def private_keys_dir(self) -> Path:
        return self.keys_dir / "private"

    @property
    def public_keys_dir(self) -> Path:
        return self.keys_dir / "public"

    @property
    def wrapped_keys_dir(self) -> Path:
        return self.keys_dir / "wrapped"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def evidence_dir(self) -> Path:
        return self.root / "evidence"

    @property
    def statutory_rate(self) -> Decimal:
        return self.lab_income_tax_rate + self.lab_pension_rate

    def ensure_directories(self) -> None:
        for path in (self.data_dir, self.lab_db_path.parent, self.private_keys_dir,
                     self.public_keys_dir, self.wrapped_keys_dir, self.logs_dir):
            path.mkdir(parents=True, exist_ok=True)

    def with_overrides(self, **changes) -> "Settings":
        return replace(self, **changes)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer") from exc


def load_settings(**overrides) -> Settings:
    """Build settings from defaults, then environment, then explicit overrides."""
    defaults = Settings()
    values = {
        "host": os.environ.get("PAYROLL_HOST", defaults.host),
        "port": _env_int("PAYROLL_PORT", defaults.port),
        "lab_plaintext_port": _env_int("PAYROLL_LAB_PORT", defaults.lab_plaintext_port),
        "lockout_cooldown_seconds": _env_int(
            "PAYROLL_LOCKOUT_SECONDS", defaults.lockout_cooldown_seconds),
        "payroll_day": _env_int("PAYROLL_DAY", defaults.payroll_day),
        "rsa_key_bits": _env_int("PAYROLL_RSA_BITS", defaults.rsa_key_bits),
        "key_passphrase": os.environ.get("PAYROLL_KEY_PASSPHRASE") or None,
    }
    if os.environ.get("PAYROLL_HOME"):
        # Optional: keep data/, keys/ and logs/ in another directory.
        values["root"] = Path(os.environ["PAYROLL_HOME"]).expanduser().resolve()
    if os.environ.get("PAYROLL_BCRYPT_ROUNDS"):
        values["bcrypt_rounds"] = _env_int("PAYROLL_BCRYPT_ROUNDS", defaults.bcrypt_rounds)
    values.update(overrides)
    settings = replace(defaults, **values)
    if not 4 <= settings.bcrypt_rounds <= 16:
        raise ValueError("bcrypt_rounds must be between 4 and 16")
    if not 1 <= settings.payroll_day <= 28:
        raise ValueError("payroll_day must be between 1 and 28")
    if settings.rsa_key_bits < 2048:
        raise ValueError("rsa_key_bits must be at least 2048")
    return settings
