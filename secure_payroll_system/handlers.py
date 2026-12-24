"""handlers.py - request dispatcher and the business logic behind each action.

``dispatch`` is the only entry point used by the server. For every request it
performs, in this order and entirely on the server:

  1. envelope validation            (is this a well-formed request?)
  2. authentication check           (is the connection signed in?)
  3. account re-check in the DB     (still active? role as of right now?)
  4. MFA check                      (HR / Finance must have passed the OTP)
  5. RBAC check                     (is this role allowed to do this action?)
  6. step-up check                  (password + fresh OTP for approvals)
  7. the handler, which validates parameters and applies object-level rules
     such as "an employee may only read their own salary slip"

Every refusal is written to the audit log. The client menus hide options a
role cannot use, but nothing here depends on that.
"""
from __future__ import annotations

import logging
import secrets
import sqlite3
from datetime import date

import database as dbm
import validation as v
from audit import RESULT_DENIED, RESULT_FAILED, RESULT_SUCCESS
from authentication import STATE_AUTHENTICATED
from config import (APP_NAME, APP_VERSION, MFA_ROLES, ROLE_EMPLOYEE, ROLE_FINANCE, ROLES)
from errors import (AccessDenied, AppError, AuthError, InvalidState, NotFound,
                    TamperingDetected, ValidationError)
from payroll import is_working_day, money, month_range
from protocol import error_response, ok_response
from rbac import (PASSWORD_CHANGE_ACTIONS, PERMISSIONS, PUBLIC_ACTIONS, actions_for,
                  is_allowed, step_up_purpose)
from scheduler import TRIGGER_LAB
from security import DecryptionError, field_aad, hash_password

log = logging.getLogger("payroll.server")
HANDLERS: dict = {}


def action(name: str):
    def register(function):
        HANDLERS[name] = function
        return function
    return register


# ================================================================ dispatch ==
def dispatch(ctx, session, request) -> dict:
    request_id = request.get("id") if isinstance(request, dict) else None
    try:
        if not isinstance(request, dict) or not isinstance(request.get("action"), str):
            raise ValidationError("Malformed request: 'action' is required.")
        params = request.get("params", {})
        if not isinstance(params, dict):
            raise ValidationError("Malformed request: 'params' must be an object.")
        return ok_response(request_id, _route(ctx, session, request["action"], params))
    except AppError as exc:
        if isinstance(exc, TamperingDetected) and not getattr(exc, "reported", False):
            _report_tampering(ctx, session, None, exc)
        if exc.code == "ACCOUNT_LOCKED" and session.state == STATE_AUTHENTICATED:
            ctx.auth.end_session(session, "account locked")
        return error_response(request_id, exc.code, exc.message)
    except Exception:   # never leak internals (SQL, stack traces) to the client
        log.exception("unhandled error while processing a request")
        _audit(ctx, session, None, "INTERNAL_ERROR", RESULT_FAILED,
               description="unexpected server error (details in server log)")
        return error_response(request_id, "INTERNAL_ERROR",
                              "The server could not process the request.")


def _audit(ctx, session, role, action_name: str, result: str, *, record_id=None,
           description: str = "", conn=None) -> None:
    ctx.audit.log(actor=session.username, role=role, action=action_name, result=result,
                  record_id=record_id, client_ip=session.client_ip,
                  description=description, conn=conn)


def _route(ctx, session, name: str, params: dict) -> dict:
    if name not in PUBLIC_ACTIONS and name not in PERMISSIONS:
        _audit(ctx, session, None, "ACCESS_DENIED", RESULT_DENIED,
               description=f"unknown action requested: {name[:40]!r}")
        raise AccessDenied("Unknown or unsupported action.", "UNKNOWN_ACTION")

    # ---- actions available before authentication completes -----------------
    if name == "ping":
        return {"pong": True, "server": APP_NAME, "version": APP_VERSION,
                "transport": session.transport}
    if name == "login":
        return ctx.auth.login(session, params.get("username"), params.get("password"))
    if name == "verify_otp":
        return ctx.auth.verify_login_otp(session, params.get("otp"))
    if name == "logout":
        ctx.auth.end_session(session, "logout")
        session.closed = True
        return {"status": "LOGGED_OUT"}

    # ---- everything else needs a fully authenticated session ---------------
    if session.state != STATE_AUTHENTICATED:
        _audit(ctx, session, None, "ACCESS_DENIED", RESULT_DENIED,
               description=f"unauthenticated request for '{name}'")
        raise AuthError("Authentication required.", "NOT_AUTHENTICATED")
    with ctx.db.read() as conn:
        user = dbm.get_user(conn, session.username)
    if user is None or not user["is_active"]:
        ctx.auth.end_session(session, "account disabled")
        raise AuthError("This account is no longer available.", "SESSION_INVALID")
    role = user["role"]     # read fresh on every request: role changes apply at once

    if role in MFA_ROLES and not session.mfa_verified:
        _audit(ctx, session, role, "ACCESS_DENIED", RESULT_DENIED,
               description=f"'{name}' refused: role requires OTP verification")
        raise AuthError("This role requires OTP verification. Please log in again.",
                        "MFA_REQUIRED")
    if not is_allowed(role, name):
        _audit(ctx, session, role, "ACCESS_DENIED", RESULT_DENIED, record_id=name,
               description=f"role {role} is not permitted to perform '{name}'")
        raise AccessDenied(f"Access denied: the {role} role is not permitted to perform "
                           f"'{name}'.")
    if user["must_change_password"] and name not in PASSWORD_CHANGE_ACTIONS:
        raise AuthError("You must change your temporary password before continuing.",
                        "PASSWORD_CHANGE_REQUIRED")
    if PERMISSIONS[name].step_up and not ctx.auth.consume_step_up(
            session, step_up_purpose(name, params)):
        _audit(ctx, session, role, "ACCESS_DENIED", RESULT_DENIED, record_id=name,
               description=f"'{name}' refused: password + OTP step-up missing or expired")
        raise AuthError("This operation requires your password and a fresh OTP.",
                        "STEP_UP_REQUIRED")
    return HANDLERS[name](ctx, session, user, params)


# ================================================================= helpers ==
def _mask(value: str, visible: int = 4) -> str:
    return "*" * max(0, len(value) - visible) + value[-visible:]


def _own_employee_id(user) -> int:
    if user["employee_id"] is None:
        raise NotFound("This account is not linked to an employee record.")
    return user["employee_id"]


def _require_employee(conn, employee_id: int):
    row = dbm.get_employee(conn, employee_id)
    if row is None:
        raise NotFound(f"Employee #{employee_id} does not exist.")
    return row


def _decrypt_identity(ctx, row) -> tuple[str, str]:
    """Decrypt CNIC and bank account; any failure means the row was altered."""
    try:
        cnic = ctx.keystore.decrypt_field(
            row["cnic_enc"], field_aad("employees", "cnic", row["employee_id"]))
        bank = ctx.keystore.decrypt_field(
            row["bank_account_enc"],
            field_aad("employees", "bank_account", row["employee_id"]))
    except DecryptionError as exc:
        raise TamperingDetected(
            f"TAMPERING DETECTED: encrypted identity fields of {row['employee_code']} failed "
            "AES-GCM authentication.", record_id=f"employee:{row['employee_id']}") from exc
    return cnic, bank


def _report_tampering(ctx, session, role, exc: TamperingDetected) -> None:
    _audit(ctx, session, role, "INTEGRITY_FAILURE", RESULT_FAILED, record_id=exc.record_id,
           description=exc.message)
    exc.reported = True


def _attendance_view(ctx, employee_id: int, month: str) -> dict:
    first, last = month_range(month)
    with ctx.db.read() as conn:
        employee = _require_employee(conn, employee_id)
        rows = dbm.list_attendance(conn, employee_id, first.isoformat(), last.isoformat())
        counts = dbm.attendance_counts(conn, employee_id, first.isoformat(), last.isoformat())
    return {"employee_id": employee_id, "employee_code": employee["employee_code"],
            "employee_name": employee["full_name"], "month": month,
            "summary": {"present": counts["PRESENT"], "absent": counts["ABSENT"],
                        "leave": counts["LEAVE"]},
            "records": [{"date": r["work_date"], "status": r["status"],
                         "recorded_by": r["recorded_by"]} for r in rows]}


# ============================================================ self-service ==
@action("whoami")
def _whoami(ctx, session, user, params):
    return {"username": user["username"], "role": user["role"],
            "employee_id": user["employee_id"], "mfa_verified": session.mfa_verified,
            "must_change_password": bool(user["must_change_password"]),
            "transport": session.transport, "permissions": actions_for(user["role"])}


@action("change_password")
def _change_password(ctx, session, user, params):
    ctx.auth.change_password(session, user, params.get("old_password"),
                             params.get("new_password"))
    return {"status": "PASSWORD_CHANGED"}


@action("my_profile")
def _my_profile(ctx, session, user, params):
    employee_id = _own_employee_id(user)
    with ctx.db.read() as conn:
        row = _require_employee(conn, employee_id)
        try:
            cnic, bank = _decrypt_identity(ctx, row)
            gross = ctx.payroll.current_gross(conn, employee_id)
        except TamperingDetected as exc:
            _report_tampering(ctx, session, user["role"], exc)
            raise
    return {"employee_id": employee_id, "employee_code": row["employee_code"],
            "full_name": row["full_name"], "department": row["department"],
            "designation": row["designation"], "email": row["email"],
            "join_date": row["join_date"], "status": row["status"],
            "cnic_masked": _mask(cnic), "bank_account_masked": _mask(bank),
            "gross_salary": money(gross) if gross is not None else None,
            "username": user["username"], "role": user["role"]}


@action("my_attendance")
def _my_attendance(ctx, session, user, params):
    return _attendance_view(ctx, _own_employee_id(user), v.require_month(params))


@action("my_slips")
def _my_slips(ctx, session, user, params):
    return {"slips": ctx.payroll.slips_for_employee(_own_employee_id(user))}


@action("my_slip")
def _my_slip(ctx, session, user, params):
    # Object-level rule: the employee id comes from the authenticated account,
    # never from the request, so another employee's slip cannot be addressed.
    if "employee_id" in params and params["employee_id"] != user["employee_id"]:
        _audit(ctx, session, user["role"], "ACCESS_DENIED", RESULT_DENIED,
               record_id=f"employee:{str(params['employee_id'])[:20]}",
               description="attempt to read another employee's salary slip")
        raise AccessDenied("Access denied: you can only view your own salary slips.")
    return ctx.payroll.slip_for_employee(
        _own_employee_id(user), v.require_month(params), actor=user["username"],
        role=user["role"], client_ip=session.client_ip)


@action("get_signing_public_key")
def _signing_key(ctx, session, user, params):
    return {"public_key_pem": ctx.keystore.signing_public_pem(),
            "fingerprint": ctx.keystore.signing_fingerprint,
            "algorithm": "RSA-PSS with SHA-256"}


# ============================================================ HR: employees ==
@action("list_employees")
def _list_employees(ctx, session, user, params):
    with ctx.db.read() as conn:
        rows = dbm.list_employees(conn)
    return {"employees": [{
        "employee_id": r["employee_id"], "employee_code": r["employee_code"],
        "full_name": r["full_name"], "department": r["department"],
        "designation": r["designation"], "status": r["status"],
        "has_salary": bool(r["has_salary"]), "username": r["username"],
        "role": r["role"]} for r in rows]}


@action("search_employees")
def _search_employees(ctx, session, user, params):
    term = v.require_str(params, "query", min_len=1, max_len=100)
    with ctx.db.read() as conn:
        rows = dbm.search_employees(conn, term)
    return {"employees": [dict(r) for r in rows]}


@action("get_employee")
def _get_employee(ctx, session, user, params):
    employee_id = v.require_int(params, "employee_id")
    with ctx.db.read() as conn:
        row = _require_employee(conn, employee_id)
        account = dbm.get_user_by_employee(conn, employee_id)
        try:
            cnic, bank = _decrypt_identity(ctx, row)
            gross = ctx.payroll.current_gross(conn, employee_id)
        except TamperingDetected as exc:
            _report_tampering(ctx, session, user["role"], exc)
            raise
    _audit(ctx, session, user["role"], "SENSITIVE_DATA_ACCESS", RESULT_SUCCESS,
           record_id=f"employee:{employee_id}",
           description="full employee record decrypted for authorised HR user")
    return {"employee_id": employee_id, "employee_code": row["employee_code"],
            "full_name": row["full_name"], "department": row["department"],
            "designation": row["designation"], "email": row["email"],
            "join_date": row["join_date"], "status": row["status"],
            "cnic": cnic, "bank_account": bank,
            "gross_salary": money(gross) if gross is not None else None,
            "username": account["username"] if account else None,
            "role": account["role"] if account else None}


@action("add_employee")
def _add_employee(ctx, session, user, params):
    full_name = v.require_str(params, "full_name", min_len=2, max_len=80, pattern=v.NAME_RE)
    department = v.require_str(params, "department", min_len=2, max_len=60)
    designation = v.require_str(params, "designation", min_len=2, max_len=60)
    email = v.optional_str(params, "email", max_len=120, pattern=v.EMAIL_RE)
    join_date = v.require_date(params, "join_date")
    cnic = v.require_str(params, "cnic", pattern=v.CNIC_RE, max_len=15)
    bank = v.require_str(params, "bank_account", pattern=v.BANK_RE, max_len=34).upper()
    username = v.require_username(params)
    gross = v.require_amount(params, "gross_salary") if params.get("gross_salary") else None

    # The new user receives a random temporary password that must be changed
    # at first login. It is returned once to HR and never stored or logged.
    temporary_password = "Tmp-" + secrets.token_urlsafe(9) + str(secrets.randbelow(10))
    password_hash = hash_password(temporary_password, ctx.settings.bcrypt_rounds)
    now = dbm.utc_iso(ctx.clock())
    try:
        with ctx.db.transaction() as conn:
            if dbm.get_user(conn, username) is not None:
                raise ValidationError(f"Username '{username}' is already in use.")
            employee_id = dbm.insert_employee(conn, full_name, department, designation,
                                              email, join_date.isoformat(), now)
            dbm.update_employee(conn, employee_id, {
                "cnic_enc": ctx.keystore.encrypt_field(
                    cnic, field_aad("employees", "cnic", employee_id)),
                "bank_account_enc": ctx.keystore.encrypt_field(
                    bank, field_aad("employees", "bank_account", employee_id)),
            }, now)
            dbm.create_user(conn, username, password_hash, ROLE_EMPLOYEE, employee_id,
                            True, now)
            _audit(ctx, session, user["role"], "EMPLOYEE_CREATED", RESULT_SUCCESS,
                   record_id=f"employee:{employee_id}", conn=conn,
                   description=f"employee EMP-{employee_id:04d} created with login "
                               f"'{username}' (role EMPLOYEE)")
            change_id = None
            if gross is not None:
                change_id = _insert_salary_change(ctx, session, user, conn, employee_id, gross,
                                                  "Initial salary on joining", now)
    except sqlite3.IntegrityError as exc:
        raise ValidationError("The employee could not be created (duplicate value).") from exc
    return {"employee_id": employee_id, "employee_code": f"EMP-{employee_id:04d}",
            "username": username, "temporary_password": temporary_password,
            "salary_change_id": change_id,
            "note": "Give the temporary password to the employee securely; it must be "
                    "changed at first login. The salary needs Finance approval."}


@action("update_employee")
def _update_employee(ctx, session, user, params):
    employee_id = v.require_int(params, "employee_id")
    changes: dict = {}
    if params.get("full_name") is not None:
        changes["full_name"] = v.require_str(params, "full_name", min_len=2, max_len=80,
                                             pattern=v.NAME_RE)
    for name in ("department", "designation"):
        if params.get(name) is not None:
            changes[name] = v.require_str(params, name, min_len=2, max_len=60)
    if params.get("email") is not None:
        changes["email"] = v.require_str(params, "email", max_len=120, pattern=v.EMAIL_RE)
    if params.get("status") is not None:
        changes["status"] = v.require_choice(params, "status", ("ACTIVE", "INACTIVE"))
    if params.get("cnic") is not None:
        changes["cnic_enc"] = ctx.keystore.encrypt_field(
            v.require_str(params, "cnic", pattern=v.CNIC_RE, max_len=15),
            field_aad("employees", "cnic", employee_id))
    if params.get("bank_account") is not None:
        changes["bank_account_enc"] = ctx.keystore.encrypt_field(
            v.require_str(params, "bank_account", pattern=v.BANK_RE, max_len=34).upper(),
            field_aad("employees", "bank_account", employee_id))
    if not changes:
        raise ValidationError("No changes were supplied.")
    with ctx.db.transaction() as conn:
        _require_employee(conn, employee_id)
        dbm.update_employee(conn, employee_id, changes, dbm.utc_iso(ctx.clock()))
        # Field names only - new values (possibly CNIC / bank) are never logged.
        fields = ", ".join(sorted(name.replace("_enc", "") for name in changes))
        _audit(ctx, session, user["role"], "EMPLOYEE_MODIFIED", RESULT_SUCCESS,
               record_id=f"employee:{employee_id}", conn=conn,
               description=f"fields updated: {fields}")
    return {"employee_id": employee_id, "updated_fields": sorted(
        name.replace("_enc", "") for name in changes)}


# =========================================================== HR: attendance ==
def _check_attendance_date(ctx, conn, work_date: date) -> None:
    if work_date > date.today():
        raise ValidationError("Attendance cannot be recorded for a future date.")
    if not is_working_day(work_date):
        raise ValidationError("Attendance is recorded for working days (Monday-Friday) only.")
    batch = dbm.get_live_batch_for_month(conn, work_date.strftime("%Y-%m"))
    if batch is not None and batch["status"] == "APPROVED":
        raise InvalidState(f"Payroll for {batch['payroll_month']} is already approved; its "
                           "attendance can no longer be changed.")


@action("record_attendance")
def _record_attendance(ctx, session, user, params):
    employee_id = v.require_int(params, "employee_id")
    work_date = v.require_date(params, "date")
    status = v.require_choice(params, "status", ("PRESENT", "ABSENT", "LEAVE"))
    with ctx.db.transaction() as conn:
        employee = _require_employee(conn, employee_id)
        if employee["status"] != "ACTIVE":
            raise InvalidState("Attendance can only be recorded for active employees.")
        _check_attendance_date(ctx, conn, work_date)
        previous = dbm.upsert_attendance(conn, employee_id, work_date.isoformat(), status,
                                         user["username"], dbm.utc_iso(ctx.clock()))
        pending = dbm.get_live_batch_for_month(conn, work_date.strftime("%Y-%m"))
        _audit(ctx, session, user["role"], "ATTENDANCE_RECORDED", RESULT_SUCCESS,
               record_id=f"employee:{employee_id}", conn=conn,
               description=f"{work_date.isoformat()}: {previous or 'no mark'} -> {status}")
    warning = None
    if pending is not None:
        warning = (f"Payroll batch #{pending['batch_id']} for this month is already prepared. "
                   "This change is not reflected in it unless Finance rejects the batch and "
                   "HR prepares it again.")
    return {"employee_id": employee_id, "date": work_date.isoformat(), "status": status,
            "previous_status": previous, "warning": warning}


@action("bulk_attendance")
def _bulk_attendance(ctx, session, user, params):
    work_date = v.require_date(params, "date")
    status = v.require_choice(params, "status", ("PRESENT", "ABSENT", "LEAVE"))
    marked = 0
    with ctx.db.transaction() as conn:
        _check_attendance_date(ctx, conn, work_date)
        day = work_date.isoformat()
        for employee in dbm.list_employees(conn, active_only=True):
            # Existing marks are kept: bulk entry only fills the gaps.
            if dbm.list_attendance(conn, employee["employee_id"], day, day):
                continue
            dbm.upsert_attendance(conn, employee["employee_id"], day, status,
                                  user["username"], dbm.utc_iso(ctx.clock()))
            marked += 1
        _audit(ctx, session, user["role"], "ATTENDANCE_RECORDED", RESULT_SUCCESS,
               record_id=f"date:{day}", conn=conn,
               description=f"bulk entry: {marked} employee(s) marked {status}")
    return {"date": work_date.isoformat(), "status": status, "employees_marked": marked}


@action("view_attendance")
def _view_attendance(ctx, session, user, params):
    return _attendance_view(ctx, v.require_int(params, "employee_id"),
                            v.require_month(params))


# =============================================================== HR: salary ==
def _insert_salary_change(ctx, session, user, conn, employee_id: int, new_gross, reason: str,
                          now: str) -> int:
    old = ctx.payroll.current_gross(conn, employee_id)
    old_enc = (ctx.payroll.encrypt_amount("salary_changes", "old_gross", old, employee_id)
               if old is not None else None)
    new_enc = ctx.payroll.encrypt_amount("salary_changes", "new_gross", new_gross, employee_id)
    try:
        change_id = dbm.insert_salary_change(conn, employee_id, old_enc, new_enc, reason,
                                             user["username"], now)
    except sqlite3.IntegrityError as exc:
        raise InvalidState("This employee already has a salary change awaiting Finance "
                           "approval.") from exc
    # Amounts are deliberately left out of the audit description.
    _audit(ctx, session, user["role"], "SALARY_CHANGE_REQUESTED", RESULT_SUCCESS,
           record_id=f"change:{change_id}", conn=conn,
           description=f"salary change proposed for employee #{employee_id}; "
                       "awaiting Finance approval")
    return change_id


@action("propose_salary_change")
def _propose_salary_change(ctx, session, user, params):
    employee_id = v.require_int(params, "employee_id")
    new_gross = v.require_amount(params, "new_gross")
    reason = v.require_str(params, "reason", min_len=5, max_len=200)
    if employee_id == user["employee_id"]:
        _audit(ctx, session, user["role"], "SALARY_CHANGE_REQUESTED", RESULT_DENIED,
               record_id=f"employee:{employee_id}",
               description="separation of duties: user tried to change their own salary")
        raise AccessDenied("Separation of duties: you cannot change your own salary.")
    with ctx.db.transaction() as conn:
        _require_employee(conn, employee_id)
        change_id = _insert_salary_change(ctx, session, user, conn, employee_id, new_gross,
                                          reason, dbm.utc_iso(ctx.clock()))
    return {"change_id": change_id, "employee_id": employee_id, "status": "PENDING",
            "note": "The new salary takes effect only after Finance approves it."}


@action("list_salary_changes")
def _list_salary_changes(ctx, session, user, params):
    status = None
    if params.get("status"):
        status = v.require_choice(params, "status", ("PENDING", "APPROVED", "REJECTED"))
    with ctx.db.read() as conn:
        rows = dbm.list_salary_changes(conn, status)
    changes = []
    for row in rows:
        item = {key: row[key] for key in (
            "change_id", "employee_id", "employee_code", "full_name", "reason", "status",
            "requested_by", "requested_at", "decided_by", "decided_at", "decision_note")}
        try:
            item["new_gross"] = money(ctx.payroll.decrypt_amount(
                "salary_changes", "new_gross", row["new_gross_enc"], row["employee_id"]))
            item["old_gross"] = (money(ctx.payroll.decrypt_amount(
                "salary_changes", "old_gross", row["old_gross_enc"], row["employee_id"]))
                if row["old_gross_enc"] else None)
        except TamperingDetected as exc:
            _report_tampering(ctx, session, user["role"], exc)
            item["new_gross"] = item["old_gross"] = "TAMPERED"
        changes.append(item)
    return {"changes": changes}


@action("decide_salary_change")
def _decide_salary_change(ctx, session, user, params):
    change_id = v.require_int(params, "change_id")
    decision = v.require_choice(params, "decision", ("APPROVE", "REJECT"))
    note = v.optional_str(params, "note", max_len=200)
    now = dbm.utc_iso(ctx.clock())
    denial = None
    try:
        with ctx.db.transaction() as conn:
            change = dbm.get_salary_change(conn, change_id)
            if change is None:
                raise NotFound(f"Salary change #{change_id} does not exist.")
            if change["status"] != "PENDING":
                raise InvalidState(f"Salary change #{change_id} is already "
                                   f"{change['status']}.")
            if change["requested_by"] == user["username"]:
                denial = "you cannot decide a salary change that you requested yourself"
            elif change["employee_id"] == user["employee_id"]:
                denial = "you cannot decide a change to your own salary"
            if denial is None:
                status = "APPROVED" if decision == "APPROVE" else "REJECTED"
                dbm.decide_salary_change(conn, change_id, status, user["username"], note, now)
                if status == "APPROVED":
                    gross = ctx.payroll.decrypt_amount(
                        "salary_changes", "new_gross", change["new_gross_enc"],
                        change["employee_id"])
                    dbm.upsert_salary_structure(
                        conn, change["employee_id"],
                        ctx.payroll.encrypt_amount("salary_structures", "gross_salary", gross,
                                                   change["employee_id"]),
                        date.today().isoformat(), change_id, now)
                _audit(ctx, session, user["role"], "SALARY_CHANGE_DECISION", RESULT_SUCCESS,
                       record_id=f"change:{change_id}", conn=conn,
                       description=f"salary change for employee #{change['employee_id']} "
                                   f"{status} (requested by {change['requested_by']})")
    except TamperingDetected as exc:
        _report_tampering(ctx, session, user["role"], exc)
        raise
    if denial is not None:
        _audit(ctx, session, user["role"], "SALARY_CHANGE_DECISION", RESULT_DENIED,
               record_id=f"change:{change_id}", description=f"separation of duties: {denial}")
        raise AccessDenied(f"Separation of duties: {denial}.")
    return {"change_id": change_id, "status": status}


# ================================================================== payroll ==
@action("prepare_payroll")
def _prepare_payroll(ctx, session, user, params):
    month = v.require_month(params)
    if month > date.today().strftime("%Y-%m"):
        raise ValidationError("Payroll cannot be prepared for a future month.")
    return ctx.payroll.prepare_batch(month, actor=user["username"], role=user["role"],
                                     via="MANUAL", client_ip=session.client_ip)


@action("list_batches")
def _list_batches(ctx, session, user, params):
    return {"batches": ctx.payroll.list_batches()}


@action("get_batch")
def _get_batch(ctx, session, user, params):
    return ctx.payroll.batch_details(v.require_int(params, "batch_id"),
                                     actor=user["username"], role=user["role"],
                                     client_ip=session.client_ip)


@action("verify_batch")
def _verify_batch(ctx, session, user, params):
    details = ctx.payroll.batch_details(v.require_int(params, "batch_id"),
                                        actor=user["username"], role=user["role"],
                                        client_ip=session.client_ip)
    tampered = [r["employee_code"] for r in details["records"] if r["integrity"] != "OK"]
    _audit(ctx, session, user["role"], "BATCH_VERIFICATION",
           RESULT_SUCCESS if details["integrity_ok"] else RESULT_FAILED,
           record_id=f"batch:{details['batch_id']}",
           description="integrity verified" if details["integrity_ok"]
           else f"{len(details['problems'])} integrity problem(s) found")
    return {"batch_id": details["batch_id"], "payroll_month": details["payroll_month"],
            "status": details["status"], "records_checked": len(details["records"]),
            "tampered_records": tampered, "integrity_ok": details["integrity_ok"],
            "batch_signature_valid": details["batch_signature_valid"],
            "problems": details["problems"]}


@action("approve_payroll")
def _approve_payroll(ctx, session, user, params):
    return ctx.payroll.approve_batch(v.require_int(params, "batch_id"),
                                     approver=user["username"], role=user["role"],
                                     client_ip=session.client_ip)


@action("reject_payroll")
def _reject_payroll(ctx, session, user, params):
    return ctx.payroll.reject_batch(
        v.require_int(params, "batch_id"),
        v.require_str(params, "reason", min_len=5, max_len=200),
        actor=user["username"], role=user["role"], client_ip=session.client_ip)


@action("scheduler_status")
def _scheduler_status(ctx, session, user, params):
    return ctx.scheduler.status()


@action("scheduler_trigger")
def _scheduler_trigger(ctx, session, user, params):
    simulated = v.require_date(params, "simulate_date") if params.get("simulate_date") else None
    return ctx.scheduler.run_once(today=simulated, trigger=TRIGGER_LAB,
                                  force=simulated is None, requested_by=user["username"])


# ============================================================ Finance / admin ==
@action("step_up_begin")
def _step_up_begin(ctx, session, user, params):
    purpose = v.require_str(params, "purpose", min_len=3, max_len=100)
    return ctx.auth.begin_step_up(session, user, params.get("password"), purpose)


@action("step_up_verify")
def _step_up_verify(ctx, session, user, params):
    return ctx.auth.complete_step_up(session, user, params.get("otp"))


@action("list_users")
def _list_users(ctx, session, user, params):
    now = ctx.clock()
    with ctx.db.read() as conn:
        rows = dbm.list_users(conn)
        result = []
        for r in rows:
            lock = dbm.get_lockout(conn, "USER", r["username"])
            locked = bool(lock and lock["locked_until"] and lock["locked_until"] > now)
            result.append({"username": r["username"], "role": r["role"],
                           "is_active": bool(r["is_active"]),
                           "employee_code": r["employee_code"], "full_name": r["full_name"],
                           "locked": locked})
    return {"users": result}


def _target_user(conn, session, params):
    username = v.require_username(params)
    target = dbm.get_user(conn, username)
    if target is None:
        raise NotFound(f"User '{username}' does not exist.")
    if target["username"] == session.username:
        raise AccessDenied("You cannot change your own account with this operation.")
    return target


@action("change_role")
def _change_role(ctx, session, user, params):
    new_role = v.require_choice(params, "new_role", ROLES)
    with ctx.db.transaction() as conn:
        target = _target_user(conn, session, params)
        old_role = target["role"]
        if old_role == new_role:
            raise ValidationError(f"User '{target['username']}' already has role {new_role}.")
        if (old_role == ROLE_FINANCE
                and dbm.count_active_users_with_role(conn, ROLE_FINANCE) <= 1):
            raise InvalidState("At least one active Finance account must remain.")
        dbm.set_user_role(conn, target["username"], new_role)
        _audit(ctx, session, user["role"], "ROLE_CHANGE", RESULT_SUCCESS,
               record_id=f"user:{target['username']}", conn=conn,
               description=f"role changed {old_role} -> {new_role} after password + OTP "
                           "step-up")
    return {"username": target["username"], "old_role": old_role, "new_role": new_role}


@action("set_user_active")
def _set_user_active(ctx, session, user, params):
    active = v.require_bool(params, "active")
    with ctx.db.transaction() as conn:
        target = _target_user(conn, session, params)
        if (not active and target["role"] == ROLE_FINANCE
                and dbm.count_active_users_with_role(conn, ROLE_FINANCE) <= 1):
            raise InvalidState("At least one active Finance account must remain.")
        dbm.set_user_active(conn, target["username"], active)
        _audit(ctx, session, user["role"], "ACCOUNT_STATUS_CHANGE", RESULT_SUCCESS,
               record_id=f"user:{target['username']}", conn=conn,
               description="account activated" if active else "account deactivated")
    return {"username": target["username"], "is_active": active}


@action("unlock_account")
def _unlock_account(ctx, session, user, params):
    username = v.require_username(params)
    was_locked = ctx.auth.unlock_account(username)
    _audit(ctx, session, user["role"], "ACCOUNT_UNLOCKED", RESULT_SUCCESS,
           record_id=f"user:{username}",
           description="lockout counter cleared by Finance" if was_locked
           else "no lockout state existed")
    return {"username": username, "lockout_cleared": was_locked}


@action("view_audit_log")
def _view_audit_log(ctx, session, user, params):
    limit = v.optional_int(params, "limit", min_value=1, max_value=500) or 50
    actor = v.optional_str(params, "actor", max_len=64)
    action_name = v.optional_str(params, "action", max_len=40)
    result = None
    if params.get("result"):
        result = v.require_choice(params, "result", (RESULT_SUCCESS, RESULT_FAILED,
                                                     RESULT_DENIED))
    entries = ctx.audit.query(limit=limit, actor=actor,
                              action=action_name.upper() if action_name else None,
                              result=result)
    _audit(ctx, session, user["role"], "AUDIT_LOG_VIEWED", RESULT_SUCCESS,
           description=f"{len(entries)} entr(ies) returned")
    return {"entries": entries}


@action("verify_audit_chain")
def _verify_audit_chain(ctx, session, user, params):
    report = ctx.audit.verify_chain()
    if not report["valid"]:
        _audit(ctx, session, user["role"], "INTEGRITY_FAILURE", RESULT_FAILED,
               record_id=f"audit:{report['first_invalid_audit_id']}",
               description="TAMPERING DETECTED: audit log hash chain is broken")
    return report


# Every registered handler must appear in the RBAC matrix and vice versa;
# a mismatch is a programming error and stops the server at import time.
_missing = set(PERMISSIONS) ^ set(HANDLERS)
if _missing:   # pragma: no cover
    raise RuntimeError(f"RBAC matrix and handlers disagree: {sorted(_missing)}")
