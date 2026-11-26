"""Phase 3D: internal second-factor service; no public endpoints or sessions.

All operations require a caller-owned transaction. Initial issuance requires
an accepted credential check in that same transaction, after CSRF/CAPTCHA and
IP/account/user locking. Resend requires fresh CSRF/CAPTCHA (login_resend).
Verification must be composed with session creation in Phase 3E, not exposed
as a reusable grant. Commit rejected OTP attempts; rollback on DB errors.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.anti_bot import verify_captcha
from app.config import Settings
from app.login_ip_block import lock_and_check_ip, normalize_client_ip
from app.login_lockout import lock_and_check_account
from app.login_security import CredentialCheck
from app.models import ActivityLog, OtpChallenge, User
from app.security_policy import NORMAL_TIMERS, SecurityTimers
from app.otp_security import (DeliveryFunction, OtpIssueError, OtpIssueResult,
                              OtpVerificationStatus, issue_otp, verify_otp)

LOGIN_RESEND_CAPTCHA_ACTION = "login_resend"


@dataclass(frozen=True, repr=False)
class LoginOtpVerification:
    status: OtpVerificationStatus
    # Internal only; populated exclusively after successful OTP consumption.
    account_id: UUID | None = None


async def verify_login_resend_captcha(token: str | None, *, settings: Settings,
                                      client: httpx.AsyncClient | None = None) -> bool:
    return await verify_captcha(token, expected_action=LOGIN_RESEND_CAPTCHA_ACTION,
                                settings=settings, client=client)


def _require_transaction(db: Session) -> None:
    if not db.in_transaction():
        raise RuntimeError("A caller-managed transaction is required")


def _now(now: datetime | None) -> datetime:
    at = now if now is not None else datetime.now(timezone.utc)
    if at.tzinfo is None or at.utcoffset() is None:
        raise ValueError("Login OTP timestamp must be timezone-aware")
    return at.astimezone(timezone.utc)


def _stored_time(db: Session, at: datetime) -> datetime:
    if at.tzinfo is None and db.get_bind().dialect.name == "sqlite":
        return at.replace(tzinfo=timezone.utc)
    return _now(at)


def _agent(value: str | None) -> str | None:
    return value[:1024] if value else None


def _check_ip(db: Session, ip: str, now: datetime | None) -> None:
    if lock_and_check_ip(db, ip, now=now).blocked:
        raise OtpIssueError("unavailable")


def _lock_account_user(db: Session, account_id: UUID, now: datetime | None) -> User:
    # Global login lock ordering: IP -> account state -> user -> OTP.
    if lock_and_check_account(db, account_id, now=now).locked:
        raise OtpIssueError("unavailable")
    user = db.scalar(select(User).where(User.id == account_id).with_for_update()
                     .execution_options(populate_existing=True))
    if user is None or user.verified_at is None:
        raise OtpIssueError("unavailable")
    return user


def _lookup_account(db: Session, challenge_id: UUID) -> UUID | None:
    return db.scalar(select(OtpChallenge.user_id).where(
        OtpChallenge.id == challenge_id, OtpChallenge.purpose == "login"))


def issue_login_otp(db: Session, *, credentials: CredentialCheck, secret_hex: str,
                    deliver: DeliveryFunction, client_ip: str | None,
                    user_agent: str | None = None, now: datetime | None = None,
                    timers: SecurityTimers = NORMAL_TIMERS) -> OtpIssueResult:
    """Issue only after trusted, fresh password verification in this transaction.

    The orchestrator must already hold IP/account/user locks during the password
    check (also coordinate password changes with those locks). CredentialCheck
    is NOT an authorization token and must never come from a client.
    """
    _require_transaction(db)
    if not isinstance(credentials, CredentialCheck) or not credentials.accepted or credentials.account_id is None:
        raise OtpIssueError("unavailable")
    ip = normalize_client_ip(client_ip)
    _check_ip(db, ip, now)
    user = _lock_account_user(db, credentials.account_id, now)
    return issue_otp(db, user_id=user.id, purpose="login", secret_hex=secret_hex,
                     deliver=deliver, now=_now(now), ip_address=ip,
                     user_agent=_agent(user_agent), manage_transaction=False, timers=timers)


def resend_login_otp(db: Session, *, challenge_id: UUID, secret_hex: str,
                     deliver: DeliveryFunction, client_ip: str | None,
                     user_agent: str | None = None, now: datetime | None = None,
                    timers: SecurityTimers = NORMAL_TIMERS) -> OtpIssueResult:
    """Resend only from the exact active, unconsumed login challenge.

    Caller must verify CSRF and a fresh login_resend CAPTCHA before calling.
    Expired or exhausted challenges require a new credential check.
    """
    _require_transaction(db)
    ip = normalize_client_ip(client_ip)
    _check_ip(db, ip, now)
    account_id = _lookup_account(db, challenge_id)
    if account_id is None:
        raise OtpIssueError("unavailable")
    _lock_account_user(db, account_id, now)
    challenge = db.scalar(select(OtpChallenge).where(
        OtpChallenge.id == challenge_id, OtpChallenge.user_id == account_id,
        OtpChallenge.purpose == "login").with_for_update()
        .execution_options(populate_existing=True))
    at = _now(now)
    if (challenge is None or challenge.consumed_at is not None
            or challenge.superseded_at is not None or challenge.failed_attempts >= 3
            or _stored_time(db, challenge.expires_at) <= at):
        raise OtpIssueError("unavailable")
    return issue_otp(db, user_id=account_id, purpose="login", secret_hex=secret_hex,
                     deliver=deliver, now=at, require_resend=True, ip_address=ip,
                     user_agent=_agent(user_agent), manage_transaction=False, timers=timers)


def verify_login_otp(db: Session, *, challenge_id: UUID, code: str, secret_hex: str,
                     client_ip: str | None, user_agent: str | None = None,
                     now: datetime | None = None) -> LoginOtpVerification:
    """Consume a login OTP with current IP/account checks, never create a session.

    Caller must verify CSRF and commit rejected attempts before returning errors.
    On success, create the session and reset counters in THIS transaction in
    Phase 3E. Never serialize the internal account_id or issue a later grant.
    Existing authenticated sessions are not affected by this policy.
    """
    _require_transaction(db)
    ip = normalize_client_ip(client_ip)
    _check_ip(db, ip, now)
    account_id = _lookup_account(db, challenge_id)
    if account_id is None:
        db.add(ActivityLog(event_type="OTP_FAILED", ip_address=ip, user_agent=_agent(user_agent),
                           details={"purpose": "login", "challenge_id": str(challenge_id), "reason": "not_found"}))
        return LoginOtpVerification(OtpVerificationStatus.UNAVAILABLE)
    _lock_account_user(db, account_id, now)
    status = verify_otp(db, user_id=account_id, purpose="login", challenge_id=challenge_id,
                        code=code, secret_hex=secret_hex, now=_now(now), ip_address=ip,
                        user_agent=_agent(user_agent), manage_transaction=False)
    if status is OtpVerificationStatus.VERIFIED:
        db.add(ActivityLog(event_type="OTP_VERIFIED", user_id=account_id,
                           ip_address=ip, user_agent=_agent(user_agent),
                           details={"purpose": "login", "challenge_id": str(challenge_id)}))
        return LoginOtpVerification(status, account_id)
    return LoginOtpVerification(status)
