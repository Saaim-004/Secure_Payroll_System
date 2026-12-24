"""validation.py - strict server-side validation of every request parameter.

The client validates input for usability, but the server never trusts it:
each handler pulls its parameters through these helpers, which reject wrong
types, out-of-range values and unexpected formats before any SQL runs.
"""
from __future__ import annotations

import re
from datetime import date
from decimal import Decimal, InvalidOperation

from errors import ValidationError

USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.]{2,31}$")
CNIC_RE = re.compile(r"^\d{5}-\d{7}-\d$")
BANK_RE = re.compile(r"^[A-Z0-9]{8,34}$")
MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'\-]{1,79}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
MAX_SALARY = Decimal("10000000.00")


def _get(params: dict, key: str, required: bool = True):
    if not isinstance(params, dict):
        raise ValidationError("Request parameters must be an object")
    value = params.get(key)
    if value is None and required:
        raise ValidationError(f"Missing required field: {key}")
    return value


def require_str(params: dict, key: str, *, min_len: int = 1, max_len: int = 200,
                pattern: re.Pattern | None = None, strip: bool = True) -> str:
    value = _get(params, key)
    if not isinstance(value, str):
        raise ValidationError(f"Field '{key}' must be text")
    if strip:
        value = value.strip()
    if not min_len <= len(value) <= max_len:
        raise ValidationError(f"Field '{key}' must be {min_len}-{max_len} characters long")
    if any(ord(ch) < 32 for ch in value):
        raise ValidationError(f"Field '{key}' contains control characters")
    if pattern is not None and not pattern.fullmatch(value):
        raise ValidationError(f"Field '{key}' has an invalid format")
    return value


def optional_str(params: dict, key: str, **kwargs) -> str | None:
    if _get(params, key, required=False) is None:
        return None
    return require_str(params, key, **kwargs)


def require_int(params: dict, key: str, *, min_value: int = 1,
                max_value: int = 2_000_000_000) -> int:
    value = _get(params, key)
    # bool is a subclass of int in Python; reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"Field '{key}' must be a whole number")
    if not min_value <= value <= max_value:
        raise ValidationError(f"Field '{key}' must be between {min_value} and {max_value}")
    return value


def optional_int(params: dict, key: str, **kwargs) -> int | None:
    if _get(params, key, required=False) is None:
        return None
    return require_int(params, key, **kwargs)


def require_bool(params: dict, key: str) -> bool:
    value = _get(params, key)
    if not isinstance(value, bool):
        raise ValidationError(f"Field '{key}' must be true or false")
    return value


def require_choice(params: dict, key: str, choices) -> str:
    value = require_str(params, key, max_len=40).upper()
    if value not in choices:
        raise ValidationError(f"Field '{key}' must be one of: {', '.join(choices)}")
    return value


def require_month(params: dict, key: str = "month") -> str:
    return require_str(params, key, min_len=7, max_len=7, pattern=MONTH_RE)


def require_date(params: dict, key: str) -> date:
    text = require_str(params, key, min_len=10, max_len=10)
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"Field '{key}' must be a date in YYYY-MM-DD format") from exc


def require_amount(params: dict, key: str) -> Decimal:
    """Parse a positive money amount with at most two decimal places."""
    value = _get(params, key)
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValidationError(f"Field '{key}' must be an amount such as 85000.00")
    try:
        amount = Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValidationError(f"Field '{key}' is not a valid amount") from exc
    if not amount.is_finite() or amount <= 0 or amount > MAX_SALARY:
        raise ValidationError(f"Field '{key}' must be greater than 0 and at most {MAX_SALARY}")
    if amount != amount.quantize(Decimal("0.01")):
        raise ValidationError(f"Field '{key}' may have at most two decimal places")
    return amount.quantize(Decimal("0.01"))


def require_username(params: dict, key: str = "username") -> str:
    value = require_str(params, key, min_len=3, max_len=32).lower()
    if not USERNAME_RE.fullmatch(value):
        raise ValidationError(
            "Username must be 3-32 characters: lowercase letters, digits, '_' or '.'")
    return value


def check_password_strength(password: str, min_length: int = 10) -> None:
    if not isinstance(password, str):
        raise ValidationError("Password must be text")
    if len(password) < min_length:
        raise ValidationError(f"Password must be at least {min_length} characters long")
    if len(password.encode("utf-8")) > 72:
        raise ValidationError("Password must be at most 72 bytes (bcrypt limit)")
    if not (any(c.isalpha() for c in password) and any(c.isdigit() for c in password)):
        raise ValidationError("Password must contain at least one letter and one digit")
