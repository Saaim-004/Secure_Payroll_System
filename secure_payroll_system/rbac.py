"""rbac.py - the role-based access control matrix.

This table is the single source of truth for "who may do what". The server
dispatcher consults it for EVERY request before a handler runs; the client
menus only mirror it for convenience. An action that is not listed here does
not exist as far as the server is concerned (default deny).

``step_up=True`` marks the most sensitive Finance operations: besides an MFA
session they need the password and a fresh OTP again for that one action.
"""
from __future__ import annotations

from dataclasses import dataclass

from config import ROLE_EMPLOYEE, ROLE_FINANCE, ROLE_HR

EVERYONE = frozenset({ROLE_EMPLOYEE, ROLE_HR, ROLE_FINANCE})
HR_ONLY = frozenset({ROLE_HR})
FINANCE_ONLY = frozenset({ROLE_FINANCE})
HR_AND_FINANCE = frozenset({ROLE_HR, ROLE_FINANCE})


@dataclass(frozen=True)
class Permission:
    roles: frozenset
    summary: str
    step_up: bool = False


# Requests that are valid before authentication has completed.
PUBLIC_ACTIONS = frozenset({"ping", "login", "verify_otp", "logout"})

# Allowed while a password change is still outstanding.
PASSWORD_CHANGE_ACTIONS = frozenset({"whoami", "change_password"})

PERMISSIONS: dict[str, Permission] = {
    # ---- every authenticated user: own data only --------------------------
    "whoami": Permission(EVERYONE, "View own session"),
    "change_password": Permission(EVERYONE, "Change own password"),
    "my_profile": Permission(EVERYONE, "View own profile"),
    "my_attendance": Permission(EVERYONE, "View own attendance"),
    "my_slips": Permission(EVERYONE, "List own salary slips"),
    "my_slip": Permission(EVERYONE, "View own salary slip"),
    "get_signing_public_key": Permission(EVERYONE, "Fetch the payroll signing public key"),
    # ---- HR: employee records, attendance, salary proposals, preparation ---
    "add_employee": Permission(HR_ONLY, "Add an employee"),
    "update_employee": Permission(HR_ONLY, "Update an employee record"),
    "get_employee": Permission(HR_ONLY, "View a full employee record"),
    "record_attendance": Permission(HR_ONLY, "Record attendance"),
    "bulk_attendance": Permission(HR_ONLY, "Record attendance for all employees"),
    "view_attendance": Permission(HR_ONLY, "View any employee's attendance"),
    "propose_salary_change": Permission(HR_ONLY, "Set or update a gross salary"),
    "prepare_payroll": Permission(HR_ONLY, "Prepare a monthly payroll batch"),
    "scheduler_trigger": Permission(HR_ONLY, "Trigger the payroll scheduler (lab demo)"),
    # ---- HR and Finance: shared read access needed for their duties --------
    "list_employees": Permission(HR_AND_FINANCE, "List employees (masked)"),
    "search_employees": Permission(HR_AND_FINANCE, "Search employees"),
    "list_salary_changes": Permission(HR_AND_FINANCE, "List salary change requests"),
    "list_batches": Permission(HR_AND_FINANCE, "List payroll batches"),
    "get_batch": Permission(HR_AND_FINANCE, "View a payroll batch"),
    "scheduler_status": Permission(HR_AND_FINANCE, "View scheduler status"),
    # ---- Finance / Admin: approval, signing, roles, audit ------------------
    "decide_salary_change": Permission(FINANCE_ONLY, "Approve or reject a salary change"),
    "step_up_begin": Permission(FINANCE_ONLY, "Start password + OTP re-authentication"),
    "step_up_verify": Permission(FINANCE_ONLY, "Complete password + OTP re-authentication"),
    "approve_payroll": Permission(FINANCE_ONLY, "Approve and sign a payroll batch",
                                  step_up=True),
    "reject_payroll": Permission(FINANCE_ONLY, "Reject a payroll batch"),
    "verify_batch": Permission(FINANCE_ONLY, "Verify batch integrity and signatures"),
    "list_users": Permission(FINANCE_ONLY, "List user accounts"),
    "change_role": Permission(FINANCE_ONLY, "Change a user's role", step_up=True),
    "set_user_active": Permission(FINANCE_ONLY, "Activate or deactivate an account"),
    "unlock_account": Permission(FINANCE_ONLY, "Clear an account lockout"),
    "view_audit_log": Permission(FINANCE_ONLY, "View the audit log"),
    "verify_audit_chain": Permission(FINANCE_ONLY, "Verify audit log integrity"),
}


def is_allowed(role: str | None, action: str) -> bool:
    permission = PERMISSIONS.get(action)
    return permission is not None and role in permission.roles


def actions_for(role: str) -> list[str]:
    return sorted(name for name, perm in PERMISSIONS.items() if role in perm.roles)


def step_up_purpose(action: str, params: dict) -> str:
    """The exact purpose string a step-up grant must carry for ``action``."""
    if action == "approve_payroll":
        return f"approve_payroll:{params.get('batch_id')}"
    if action == "change_role":
        return (f"change_role:{str(params.get('username', '')).strip().lower()}:"
                f"{str(params.get('new_role', '')).strip().upper()}")
    return action
