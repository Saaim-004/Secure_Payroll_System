"""authentication.py - passwords, OTP second factor, lockout and step-up.

Flow
----
* Employee      : password                      -> authenticated session
* HR / Finance  : password -> 6-digit OTP (3 min) -> authenticated MFA session
* Finance approval / role change: password + fresh OTP again (step-up) that
  is bound to that one action and can be used only once.

Lockout
-------
Failed passwords and failed OTPs are counted per username and per client IP.
Three consecutive failures on an account lock it for a cooldown; while it is
locked even the correct password is refused. The counter of an MFA account is
only cleared after the OTP succeeds, so knowing the password does not give an
attacker unlimited OTP guesses.
"""
from __future__ import annotations

import math
import os
import secrets
import sys
import time
from dataclasses import dataclass, field

import database as dbm
from audit import RESULT_DENIED, RESULT_FAILED, RESULT_SUCCESS
from config import MFA_ROLES
from errors import AuthError, ValidationError
from security import generate_otp, hash_otp, hash_password, verify_otp, verify_password
from validation import USERNAME_RE, check_password_strength

STATE_ANONYMOUS = "ANONYMOUS"
STATE_OTP_PENDING = "OTP_PENDING"
STATE_AUTHENTICATED = "AUTHENTICATED"

PURPOSE_LOGIN = "LOGIN"
PURPOSE_STEP_UP = "STEP_UP"


@dataclass
class Session:
    """Server-side state of one client connection. Nothing here is trusted
    from the client: the server fills it in after verifying credentials."""

    client_ip: str
    transport: str
    session_id: str = field(default_factory=lambda: secrets.token_hex(16))
    state: str = STATE_ANONYMOUS
    username: str | None = None
    mfa_verified: bool = False
    pending_challenge_id: int | None = None
    pending_step_up: dict | None = None
    step_up: dict | None = None
    persisted: bool = False
    closed: bool = False

    def reset(self) -> None:
        self.state = STATE_ANONYMOUS
        self.username = None
        self.mfa_verified = False
        self.pending_challenge_id = None
        self.pending_step_up = None
        self.step_up = None


def console_otp_sender(username: str, otp: str, purpose: str, ttl_seconds: int) -> None:
    """Development OTP delivery channel.

    The code is printed on the SERVER console only. It is not written to the
    database (only a keyed hash is), not written to any log file and never
    sent to the client. A production system would deliver it by SMS, e-mail
    or an authenticator app instead.
    """
    lines = [
        "DEV OTP DELIVERY  (local laboratory channel - not logged)",
        f"user: {username}    purpose: {purpose}",
        f"one-time code: {otp}    valid for {ttl_seconds} seconds",
    ]
    width = max(len(line) for line in lines) + 2
    border = "+" + "-" * width + "+"
    out = [border] + ["| " + line.ljust(width - 1) + "|" for line in lines] + [border]
    print("\n".join(out), file=sys.stdout, flush=True)


class AuthService:
    def __init__(self, db, keystore, audit, settings, otp_sender=None, clock=time.time):
        self._db = db
        self._audit = audit
        self._settings = settings
        self._otp_key = keystore.subkey("otp-hash")
        self._otp_sender = otp_sender or console_otp_sender
        self._clock = clock
        # Verified against when the username does not exist, so that response
        # time does not reveal which usernames are real.
        self._dummy_hash = hash_password(secrets.token_urlsafe(24), settings.bcrypt_rounds)

    # ------------------------------------------------------------ lockout --
    def _locked_seconds(self, conn, subject_type: str, subject: str, now: float) -> int:
        row = dbm.get_lockout(conn, subject_type, subject)
        if row is None or row["locked_until"] is None or row["locked_until"] <= now:
            return 0
        return max(1, math.ceil(row["locked_until"] - now))

    def _register_failure(self, conn, username: str, role: str | None, client_ip: str,
                          now: float) -> int:
        """Count one failure for the account and the IP; return lock seconds."""
        s = self._settings
        user_lock = 0
        subjects = (
            ("USER", username, s.max_failed_attempts, s.lockout_cooldown_seconds),
            ("IP", client_ip, s.ip_max_failed_attempts, s.ip_lockout_cooldown_seconds),
        )
        for subject_type, subject, limit, cooldown in subjects:
            row = dbm.get_lockout(conn, subject_type, subject)
            count = row["failed_count"] if row else 0
            if (subject_type == "IP" and row and row["last_failure_at"]
                    and now - row["last_failure_at"] > cooldown):
                count = 0  # the per-IP window has passed; start counting again
            count += 1
            locked_until = None
            if count >= limit:
                locked_until = now + cooldown
                count = 0
            dbm.save_lockout(conn, subject_type, subject, count, now, locked_until)
            if locked_until is None:
                continue
            if subject_type == "USER":
                user_lock = cooldown
                self._audit.log(
                    actor=username, role=role, action="ACCOUNT_LOCKED", result=RESULT_DENIED,
                    record_id=username, client_ip=client_ip, conn=conn,
                    description=f"ALERT: account locked for {cooldown}s after {limit} "
                                "consecutive failed attempts")
            else:
                self._audit.log(
                    actor=username, role=role, action="IP_RATE_LIMITED", result=RESULT_DENIED,
                    record_id=client_ip, client_ip=client_ip, conn=conn,
                    description=f"ALERT: client address blocked for {cooldown}s after {limit} "
                                "failed attempts")
        return user_lock

    def unlock_account(self, username: str) -> bool:
        with self._db.transaction() as conn:
            existed = dbm.get_lockout(conn, "USER", username) is not None
            dbm.clear_lockout(conn, "USER", username)
        return existed

    # ---------------------------------------------------------------- OTP --
    def _issue_otp(self, conn, username: str, purpose: str, client_ip: str,
                   now: float) -> tuple[int, str]:
        """Create a challenge; only the keyed hash of the code is stored."""
        otp = generate_otp(self._settings.otp_digits)
        salt = os.urandom(16)
        dbm.invalidate_otp_challenges(conn, username, purpose)
        challenge_id = dbm.insert_otp_challenge(
            conn, username, purpose, salt.hex(), hash_otp(otp, salt, self._otp_key),
            now, now + self._settings.otp_ttl_seconds, client_ip)
        return challenge_id, otp

    def _deliver(self, username: str, otp: str, purpose: str) -> None:
        self._otp_sender(username, otp, purpose, self._settings.otp_ttl_seconds)

    def _check_otp(self, session: Session, challenge_id: int | None, code,
                   role: str | None) -> None:
        """Verify an OTP; raises AuthError on every kind of failure."""
        now = self._clock()
        username, ip = session.username, session.client_ip
        error: AuthError | None = None
        with self._db.transaction() as conn:
            locked = self._locked_seconds(conn, "USER", username, now)
            challenge = dbm.get_otp_challenge(conn, challenge_id) if challenge_id else None
            if locked:
                error = AuthError(f"Account is locked. Try again in {locked} seconds.",
                                  "ACCOUNT_LOCKED")
            elif (challenge is None or challenge["consumed"]
                  or challenge["username"] != username):
                error = AuthError("No active OTP. Please start again.", "OTP_INVALID")
            elif now > challenge["expires_at"]:
                dbm.update_otp_challenge(conn, challenge_id, challenge["attempts"], True)
                self._audit.log(actor=username, role=role, action="OTP_VERIFICATION",
                                result=RESULT_FAILED, client_ip=ip, conn=conn,
                                description=f"{challenge['purpose']}: OTP expired")
                error = AuthError("The OTP has expired. Please start again.", "OTP_EXPIRED")
            elif not verify_otp(code, bytes.fromhex(challenge["otp_salt"]),
                                challenge["otp_hash"], self._otp_key):
                attempts = challenge["attempts"] + 1
                self._audit.log(actor=username, role=role, action="OTP_VERIFICATION",
                                result=RESULT_FAILED, client_ip=ip, conn=conn,
                                description=f"{challenge['purpose']}: incorrect OTP "
                                            f"(attempt {attempts})")
                lock = self._register_failure(conn, username, role, ip, now)
                exhausted = bool(lock) or attempts >= self._settings.otp_max_attempts
                dbm.update_otp_challenge(conn, challenge_id, attempts, exhausted)
                if lock:
                    error = AuthError(
                        f"Too many failed attempts. Account locked for {lock} seconds.",
                        "ACCOUNT_LOCKED")
                elif exhausted:
                    error = AuthError("Too many incorrect codes. Please start again.",
                                      "OTP_INVALID")
                else:
                    left = self._settings.otp_max_attempts - attempts
                    error = AuthError(f"Incorrect OTP. {left} attempt(s) remaining.",
                                      "OTP_INCORRECT")
            else:
                dbm.update_otp_challenge(conn, challenge_id, challenge["attempts"], True)
                dbm.clear_lockout(conn, "USER", username)
                self._audit.log(actor=username, role=role, action="OTP_VERIFICATION",
                                result=RESULT_SUCCESS, client_ip=ip, conn=conn,
                                description=f"{challenge['purpose']}: OTP accepted")
        if error is not None:
            raise error

    # -------------------------------------------------------------- login --
    def login(self, session: Session, username, password) -> dict:
        if session.state != STATE_ANONYMOUS:
            raise AuthError("Already signed in on this connection. Log out first.",
                            "ALREADY_AUTHENTICATED")
        ip = session.client_ip
        now = self._clock()
        generic = AuthError("Invalid username or password.", "INVALID_CREDENTIALS")
        if not isinstance(username, str) or not isinstance(password, str):
            raise generic
        name = username.strip().lower()
        well_formed = bool(USERNAME_RE.fullmatch(name))
        # Malformed names are counted under one fixed key so an attacker
        # cannot fill the lockout table with arbitrary strings.
        lock_key = name if well_formed else "<malformed>"

        with self._db.read() as conn:
            locked = (self._locked_seconds(conn, "IP", ip, now)
                      or self._locked_seconds(conn, "USER", lock_key, now))
            row = dbm.get_user(conn, name) if well_formed else None
        if locked:
            self._audit.log(actor=lock_key, role=None, action="LOGIN", result=RESULT_DENIED,
                            client_ip=ip,
                            description=f"login refused: locked for another {locked}s")
            raise AuthError(f"Too many failed attempts. Try again in {locked} seconds.",
                            "ACCOUNT_LOCKED")

        # bcrypt runs outside any transaction so it never holds the write lock.
        password_ok = verify_password(password, row["password_hash"] if row
                                      else self._dummy_hash)
        if not (row is not None and password_ok and row["is_active"]):
            with self._db.transaction() as conn:
                self._audit.log(actor=lock_key, role=None, action="LOGIN",
                                result=RESULT_FAILED, client_ip=ip, conn=conn,
                                description="login failed: invalid credentials")
                lock = self._register_failure(conn, lock_key, None, ip, now)
            if lock:
                raise AuthError(f"Too many failed attempts. Account locked for {lock} seconds.",
                                "ACCOUNT_LOCKED")
            raise generic

        role = row["role"]
        session.username = row["username"]
        otp = None
        with self._db.transaction() as conn:
            if role in MFA_ROLES:
                session.pending_challenge_id, otp = self._issue_otp(
                    conn, session.username, PURPOSE_LOGIN, ip, now)
                session.state = STATE_OTP_PENDING
                self._audit.log(actor=session.username, role=role, action="LOGIN",
                                result=RESULT_SUCCESS, client_ip=ip, conn=conn,
                                description="password verified; OTP challenge issued")
            else:
                dbm.clear_lockout(conn, "USER", session.username)
                self._open_session(conn, session, role, now, mfa=False)
                self._audit.log(actor=session.username, role=role, action="LOGIN",
                                result=RESULT_SUCCESS, client_ip=ip, conn=conn,
                                description="login successful (password)")
        if otp is not None:
            self._deliver(session.username, otp, PURPOSE_LOGIN)
            return {"status": "OTP_REQUIRED", "username": session.username, "role": role,
                    "otp_ttl_seconds": self._settings.otp_ttl_seconds}
        return {"status": "AUTHENTICATED", "username": session.username, "role": role,
                "must_change_password": bool(row["must_change_password"])}

    def _open_session(self, conn, session: Session, role: str, now: float, mfa: bool) -> None:
        session.state = STATE_AUTHENTICATED
        session.mfa_verified = mfa
        session.pending_challenge_id = None
        stamp = dbm.utc_iso(now)
        dbm.insert_session(conn, session.session_id, session.username, role, session.client_ip,
                           session.transport, stamp, stamp if mfa else None)
        session.persisted = True

    def verify_login_otp(self, session: Session, code) -> dict:
        if session.state != STATE_OTP_PENDING:
            raise AuthError("There is no OTP challenge to answer.", "NO_PENDING_OTP")
        with self._db.read() as conn:
            row = dbm.get_user(conn, session.username)
        role = row["role"] if row else None
        try:
            self._check_otp(session, session.pending_challenge_id, code, role)
        except AuthError as exc:
            if exc.code != "OTP_INCORRECT":
                session.reset()          # expired / locked / exhausted: start over
            raise
        if row is None or not row["is_active"]:
            session.reset()
            raise AuthError("Account is not available.", "INVALID_CREDENTIALS")
        with self._db.transaction() as conn:
            self._open_session(conn, session, role, self._clock(), mfa=True)
            self._audit.log(actor=session.username, role=role, action="LOGIN_MFA",
                            result=RESULT_SUCCESS, client_ip=session.client_ip, conn=conn,
                            description="login successful (password + OTP)")
        return {"status": "AUTHENTICATED", "username": session.username, "role": role,
                "must_change_password": bool(row["must_change_password"])}

    def end_session(self, session: Session, reason: str) -> None:
        if session.persisted:
            with self._db.transaction() as conn:
                dbm.end_session(conn, session.session_id, reason, dbm.utc_iso(self._clock()))
                self._audit.log(actor=session.username, role=None, action="LOGOUT",
                                result=RESULT_SUCCESS, client_ip=session.client_ip, conn=conn,
                                record_id=session.session_id[:12],
                                description=f"session ended: {reason}")
            session.persisted = False
        session.reset()

    # ------------------------------------------------------------ step-up --
    def _verify_current_password(self, session: Session, user, password, action: str) -> None:
        """Re-check the password of a signed-in user (counts towards lockout)."""
        now = self._clock()
        ip = session.client_ip
        with self._db.read() as conn:
            locked = self._locked_seconds(conn, "USER", session.username, now)
        if locked:
            raise AuthError(f"Account is locked. Try again in {locked} seconds.",
                            "ACCOUNT_LOCKED")
        if isinstance(password, str) and verify_password(password, user["password_hash"]):
            return
        with self._db.transaction() as conn:
            self._audit.log(actor=session.username, role=user["role"], action=action,
                            result=RESULT_FAILED, client_ip=ip, conn=conn,
                            description="password re-verification failed")
            lock = self._register_failure(conn, session.username, user["role"], ip, now)
        if lock:
            raise AuthError(f"Too many failed attempts. Account locked for {lock} seconds.",
                            "ACCOUNT_LOCKED")
        raise AuthError("Incorrect password.", "INVALID_CREDENTIALS")

    def begin_step_up(self, session: Session, user, password, purpose: str) -> dict:
        self._verify_current_password(session, user, password, "STEP_UP")
        now = self._clock()
        with self._db.transaction() as conn:
            challenge_id, otp = self._issue_otp(conn, session.username, PURPOSE_STEP_UP,
                                                session.client_ip, now)
            self._audit.log(actor=session.username, role=user["role"], action="STEP_UP",
                            result=RESULT_SUCCESS, client_ip=session.client_ip, conn=conn,
                            record_id=purpose,
                            description="password re-verified; step-up OTP issued")
        session.pending_step_up = {"challenge_id": challenge_id, "purpose": purpose}
        session.step_up = None
        self._deliver(session.username, otp, f"{PURPOSE_STEP_UP} {purpose}")
        return {"status": "OTP_REQUIRED", "purpose": purpose,
                "otp_ttl_seconds": self._settings.otp_ttl_seconds}

    def complete_step_up(self, session: Session, user, code) -> dict:
        pending = session.pending_step_up
        if not pending:
            raise AuthError("There is no step-up challenge to answer.", "NO_PENDING_OTP")
        try:
            self._check_otp(session, pending["challenge_id"], code, user["role"])
        except AuthError as exc:
            if exc.code != "OTP_INCORRECT":
                session.pending_step_up = None
            raise
        session.pending_step_up = None
        session.step_up = {"purpose": pending["purpose"],
                           "expires_at": self._clock() + self._settings.step_up_ttl_seconds}
        return {"status": "STEP_UP_GRANTED", "purpose": pending["purpose"],
                "valid_seconds": self._settings.step_up_ttl_seconds}

    def consume_step_up(self, session: Session, purpose: str) -> bool:
        """A step-up grant is bound to one action and is single-use."""
        grant, session.step_up = session.step_up, None
        return bool(grant and grant["purpose"] == purpose
                    and grant["expires_at"] >= self._clock())

    # ----------------------------------------------------------- password --
    def change_password(self, session: Session, user, old_password, new_password) -> None:
        self._verify_current_password(session, user, old_password, "PASSWORD_CHANGE")
        check_password_strength(new_password, self._settings.min_password_length)
        if new_password == old_password:
            raise ValidationError("The new password must differ from the current one.")
        new_hash = hash_password(new_password, self._settings.bcrypt_rounds)
        with self._db.transaction() as conn:
            dbm.set_user_password(conn, session.username, new_hash,
                                  dbm.utc_iso(self._clock()))
            self._audit.log(actor=session.username, role=user["role"],
                            action="PASSWORD_CHANGE", result=RESULT_SUCCESS,
                            client_ip=session.client_ip, conn=conn,
                            record_id=session.username, description="password changed")
