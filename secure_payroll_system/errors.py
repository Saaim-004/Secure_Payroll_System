"""errors.py - application error types shared by the server-side modules.

Every error carries a stable machine-readable ``code`` that is sent to the
client, and a human-readable ``message`` that never contains secrets, stack
traces or SQL text.
"""
from __future__ import annotations


class AppError(Exception):
    code = "APP_ERROR"

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code


class ValidationError(AppError):
    code = "VALIDATION_ERROR"


class AuthError(AppError):
    code = "AUTH_ERROR"


class AccessDenied(AppError):
    code = "ACCESS_DENIED"


class NotFound(AppError):
    code = "NOT_FOUND"


class InvalidState(AppError):
    code = "INVALID_STATE"


class DuplicatePayrollError(AppError):
    code = "DUPLICATE_PAYROLL"


class TamperingDetected(AppError):
    """Raised when AES-GCM, HMAC-SHA256 or RSA-PSS verification fails."""

    code = "INTEGRITY_VIOLATION"

    def __init__(self, message: str, record_id: int | str | None = None):
        super().__init__(message)
        self.record_id = record_id
