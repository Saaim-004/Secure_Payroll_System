"""Shared helpers for the automated tests (thin wrapper around ``lab.py``)."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from client import PayrollClient, ServerError  # noqa: E402
from config import ROLE_EMPLOYEE, ROLE_FINANCE, ROLE_HR  # noqa: E402
from lab import (EMPLOYEE_USER, FINANCE_USER, HR_USER, OTHER_EMPLOYEE_USER,  # noqa: E402
                 OTHER_FINANCE_USER, OTHER_HR_USER, ROLE_OF, LabEnvironment, OtpInbox)
from protocol import MODE_PLAINTEXT, MODE_SECURE  # noqa: E402
from seed_data import DEMO_PASSWORDS  # noqa: E402


def error_code(callable_, *args, **kwargs) -> str:
    """Run a request that is expected to fail and return the server error code."""
    try:
        callable_(*args, **kwargs)
    except ServerError as exc:
        return exc.code
    return "NO_ERROR"


__all__ = ["LabEnvironment", "ServerError", "PayrollClient", "error_code", "EMPLOYEE_USER",
           "OTHER_EMPLOYEE_USER", "HR_USER", "OTHER_HR_USER", "FINANCE_USER",
           "OTHER_FINANCE_USER", "DEMO_PASSWORDS", "ROLE_OF", "ROLE_EMPLOYEE", "ROLE_HR",
           "ROLE_FINANCE", "MODE_PLAINTEXT", "MODE_SECURE", "OtpInbox", "PROJECT_ROOT"]
