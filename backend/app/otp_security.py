"""Instructor-required six-digit OTP security, reusable for three auth flows.

No public routes are exposed in this phase. Route integration must establish
identity (correct password for login; checked security answer for reset) BEFORE
calling `issue_otp` and must enforce CAPTCHA and account/IP lockouts separately.

This service owns its DB transaction; pass a fresh SQLAlchemy Session.
Each issued code is delivered by email, but ONLY an HMAC digest is persisted.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable, Literal

from sqlalchemy import select, or_, and_
from sqlalchemy.orm import Session

from app.models import ActivityLog, OtpChallenge, User
from app.security_policy import NORMAL_TIMERS, SecurityTimers

OtpPurpose = Literal["registration", "login", "password_reset", "password_change"]
PURPOSES = frozenset(("registration", "login", "password_reset", "password_change"))
OTP_TTL = timedelta(seconds=NORMAL_TIMERS.otp_expiration_seconds)
OTP_RESEND_COOLDOWN = timedelta(seconds=NORMAL_TIMERS.otp_resend_cooldown_seconds)
OTP_RESEND_WINDOW = timedelta(seconds=NORMAL_TIMERS.otp_resend_window_seconds)
OTP_MAX_RESENDS = 3
OTP_MAX_TOTAL_SENDS = 4  # Initial send + 3 resends across purposes, per account
OTP_MAX_FAILED_ATTEMPTS = 3
_CODE_RE = re.compile(r"[0-9]{6}", re.ASCII)

# (recipient, purpose, code, expires_at); the concrete SMTP mailer is injected.
DeliveryFunction = Callable[[str, str, str, datetime], None]


class OtpIssueError(Exception):
    """Safe operational outcome; never echo user existence or secrets to clients."""

    def __init__(self, reason: str, retry_after_seconds: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.retry_after_seconds = retry_after_seconds


class OtpVerificationStatus(str, Enum):
    VERIFIED = "verified"
    INVALID = "invalid"
    EXPIRED = "expired"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class OtpIssueResult:
    challenge_id: uuid.UUID
    expires_at: datetime
    next_resend_at: datetime
    resends_remaining_in_window: int
    # Deliberately NO OTP or email address in the result.


def generate_otp() -> str:
    """Cryptographically secure, always exactly six ASCII digits."""
    return f"{secrets.randbelow(1_000_000):06d}"


def _key_bytes(secret_hex: str) -> bytes:
    try:
        raw = bytes.fromhex(secret_hex)
    except (TypeError, ValueError) as exc:
        raise ValueError("OTP_HMAC_KEY must be a 64+ character hex secret") from exc
    if len(raw) < 32:
        raise ValueError("OTP_HMAC_KEY must contain at least 32 random bytes")
    return raw


def otp_digest(
    *,
    code: str,
    challenge_id: uuid.UUID,
    user_id: str | uuid.UUID,
    purpose: OtpPurpose,
    secret_hex: str,
) -> str:
    """Keyed digest prevents brute-forcing six-digit codes from a stolen DB."""
    key = _key_bytes(secret_hex)
    payload = f"vernal-otp-v1|{challenge_id}|{user_id}|{purpose}|{code}".encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def is_valid_otp_format(code: object) -> bool:
    return isinstance(code, str) and _CODE_RE.fullmatch(code) is not None


def _aware(dt: datetime) -> datetime:
    """SQLAlchemy with PostgreSQL returns timezone-aware timestamps."""
    if dt.tzinfo is None:
        raise ValueError("OTP timestamps must be timezone-aware")
    return dt.astimezone(timezone.utc)


def enforce_send_limits(recent_challenges: list[OtpChallenge], *, now: datetime,
                        timers: SecurityTimers = NORMAL_TIMERS) -> None:
    """A single cooldown and rolling cap per account, all purposes.

    Include sends within both the cooldown and rolling window. Every send
    creates its own challenge row; requesting fresh challenges does not reset counts.
    """
    now = _aware(now)
    window = timedelta(seconds=timers.otp_resend_window_seconds)
    cooldown = timedelta(seconds=timers.otp_resend_cooldown_seconds)
    recent = [c for c in recent_challenges if _aware(c.created_at) >= now - window]
    if recent_challenges:
        last = max(_aware(c.created_at) for c in recent_challenges)
        if last + cooldown > now:
            seconds = int((last + cooldown - now).total_seconds() + 0.999999)
            raise OtpIssueError("cooldown", retry_after_seconds=max(1, seconds))
    if len(recent) >= OTP_MAX_TOTAL_SENDS or sum(bool(c.is_resend) for c in recent) >= OTP_MAX_RESENDS:
        raise OtpIssueError("rate_limited", retry_after_seconds=timers.otp_resend_window_seconds)


def _record_event(
    db: Session, kind: str, *, user_id: str | uuid.UUID | None,
    purpose: str, challenge_id: uuid.UUID | None,
    ip_address: str | None = None, user_agent: str | None = None,
    reason: str | None = None,
) -> None:
    details = {"purpose": purpose}
    if challenge_id is not None:
        details["challenge_id"] = str(challenge_id)
    if reason:
        details["reason"] = reason
    db.add(ActivityLog(
        event_type=kind, user_id=user_id, ip_address=ip_address,
        user_agent=user_agent, details=details,
    ))


def issue_otp(
    db: Session,
    *,
    user_id: str | uuid.UUID,
    purpose: OtpPurpose,
    secret_hex: str,
    deliver: DeliveryFunction,
    now: datetime | None = None,
    require_resend: bool = False,
    ip_address: str | None = None,
    user_agent: str | None = None,
    manage_transaction: bool = True,
    timers: SecurityTimers = NORMAL_TIMERS,
    bound_session_id: uuid.UUID | None = None,
) -> OtpIssueResult:
    """Create and email a code, canceling earlier active codes.

    Uses a row lock on the user to serialize all OTP sends for that account.
    The SMTP delivery happens inside the transaction. A mail failure rolls back
    the issue; a rare commit failure after delivery leaves an unusable code.
    """
    if purpose not in PURPOSES:
        raise ValueError("unsupported OTP purpose")
    if (purpose == "password_change") != (bound_session_id is not None):
        raise ValueError("invalid OTP session binding")
    _key_bytes(secret_hex)  # Fail before any I/O if OTP protection isn't configured.
    current_time = _aware(now or datetime.now(timezone.utc))

    # Registration can include OTP issuance inside its existing transaction,
    # so SMTP failure also rolls back the account and its audit records.
    # Other callers retain the original standalone transaction behavior.
    if not manage_transaction and not db.in_transaction():
        raise RuntimeError("A caller-managed transaction is required")
    with (db.begin() if manage_transaction else nullcontext()):
        user = db.execute(
            select(User).where(User.id == user_id).with_for_update()
        ).scalar_one_or_none()
        if user is None:
            raise OtpIssueError("unavailable")
        if (purpose == "registration") != (user.verified_at is None):
            raise OtpIssueError("unavailable")

        window = timedelta(seconds=timers.otp_resend_window_seconds)
        cooldown = timedelta(seconds=timers.otp_resend_cooldown_seconds)
        candidates = db.execute(
            select(OtpChallenge)
            .where(
                OtpChallenge.user_id == user_id,
                or_(OtpChallenge.created_at >= current_time - max(window, cooldown),
                    and_(OtpChallenge.consumed_at.is_(None),
                         OtpChallenge.superseded_at.is_(None),
                         OtpChallenge.expires_at > current_time)),
            )
            .order_by(OtpChallenge.created_at.desc(), OtpChallenge.id.desc())
        ).scalars().all()
        enforce_send_limits(candidates, now=current_time, timers=timers)
        recent = [c for c in candidates if _aware(c.created_at) >= current_time - window]

        active = [c for c in candidates if (
            c.consumed_at is None and c.superseded_at is None
            and _aware(c.expires_at) > current_time
        )]
        previous_same_purpose = any(c.purpose == purpose for c in active)
        if require_resend and not previous_same_purpose:
            raise OtpIssueError("unavailable")
        is_resend = previous_same_purpose
        if is_resend and sum(bool(c.is_resend) for c in recent) >= OTP_MAX_RESENDS:
            raise OtpIssueError("rate_limited", retry_after_seconds=timers.otp_resend_window_seconds)

        challenge_id = uuid.uuid4()
        code = generate_otp()
        expires_at = current_time + timedelta(seconds=timers.otp_expiration_seconds)
        digest = otp_digest(
            code=code, challenge_id=challenge_id, user_id=user_id,
            purpose=purpose, secret_hex=secret_hex,
        )
        # Do not store raw codes in DB/logs/errors.
        deliver(user.email, purpose, code, expires_at)

        # Cancel ALL earlier unconsumed challenges across purposes, not just
        # recent rows; correct old OTPs can no longer authenticate.
        old = db.execute(
            select(OtpChallenge).where(
                OtpChallenge.user_id == user_id,
                OtpChallenge.consumed_at.is_(None),
                OtpChallenge.superseded_at.is_(None),
            ).with_for_update()
        ).scalars().all()
        for item in old:
            item.superseded_at = current_time

        db.add(OtpChallenge(
            id=challenge_id, user_id=user_id, purpose=purpose, bound_session_id=bound_session_id,
            code_digest=digest, is_resend=is_resend,
            failed_attempts=0, created_at=current_time, expires_at=expires_at,
        ))
        _record_event(
            db, "OTP_SENT", user_id=user_id, purpose=purpose,
            challenge_id=challenge_id, ip_address=ip_address, user_agent=user_agent,
        )
    recent_resends = sum(bool(c.is_resend) for c in recent) + int(is_resend)
    return OtpIssueResult(
        challenge_id=challenge_id,
        expires_at=expires_at,
        next_resend_at=current_time + cooldown,
        resends_remaining_in_window=max(0, OTP_MAX_RESENDS - recent_resends),
    )


def verify_otp(
    db: Session,
    *,
    user_id: str | uuid.UUID | None,
    purpose: OtpPurpose,
    challenge_id: uuid.UUID,
    code: str,
    secret_hex: str,
    now: datetime | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    manage_transaction: bool = True,
    bound_session_id: uuid.UUID | None = None,
) -> OtpVerificationStatus:
    """Atomically consume OTP; 3 wrong entries cancel it forever.

    For registration only, mark the account verified. Login session creation
    and reset-grant creation will be added in their respective phases.
    With manage_transaction=False the caller MUST commit rejected attempts
    too, and must include successful consumption and its grant/session in
    the same transaction.
    """
    if purpose not in PURPOSES:
        raise ValueError("unsupported OTP purpose")
    if (purpose == "password_change") != (bound_session_id is not None):
        raise ValueError("invalid OTP session binding")
    _key_bytes(secret_hex)
    current_time = _aware(now or datetime.now(timezone.utc))

    if not manage_transaction and not db.in_transaction():
        raise RuntimeError("A caller-managed transaction is required")
    with (db.begin() if manage_transaction else nullcontext()):
        # Resolve a challenge's account without taking a row lock first.
        # Locking User before OtpChallenge prevents a deadlock with resend,
        # which also locks the user row before touching OTP challenges.
        if user_id is None:
            lookup = db.execute(
                select(OtpChallenge).where(
                    OtpChallenge.id == challenge_id,
                    OtpChallenge.purpose == purpose,
                )
            ).scalar_one_or_none()
            if lookup is None:
                _record_event(db, "OTP_FAILED", user_id=None, purpose=purpose,
                              challenge_id=challenge_id, reason="not_found",
                              ip_address=ip_address, user_agent=user_agent)
                return OtpVerificationStatus.UNAVAILABLE
            user_id = lookup.user_id

        user = db.execute(
            select(User).where(User.id == user_id).with_for_update()
        ).scalar_one_or_none()
        if user is None:
            return OtpVerificationStatus.UNAVAILABLE

        challenge = db.execute(
            select(OtpChallenge)
            .where(OtpChallenge.id == challenge_id, OtpChallenge.user_id == user_id,
                   OtpChallenge.purpose == purpose)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one_or_none()
        if challenge is None:
            _record_event(db, "OTP_FAILED", user_id=user_id, purpose=purpose,
                          challenge_id=challenge_id, reason="not_found",
                          ip_address=ip_address, user_agent=user_agent)
            return OtpVerificationStatus.UNAVAILABLE
        if purpose == "password_change" and challenge.bound_session_id != bound_session_id:
            return OtpVerificationStatus.UNAVAILABLE
        if challenge.consumed_at is not None or challenge.superseded_at is not None:
            _record_event(db, "OTP_FAILED", user_id=user_id, purpose=purpose,
                          challenge_id=challenge_id, reason="used_or_cancelled",
                          ip_address=ip_address, user_agent=user_agent)
            return OtpVerificationStatus.UNAVAILABLE
        if _aware(challenge.expires_at) <= current_time:
            challenge.superseded_at = current_time
            _record_event(db, "OTP_FAILED", user_id=user_id, purpose=purpose,
                          challenge_id=challenge_id, reason="expired",
                          ip_address=ip_address, user_agent=user_agent)
            return OtpVerificationStatus.EXPIRED

        correct = is_valid_otp_format(code) and hmac.compare_digest(
            challenge.code_digest,
            otp_digest(
                code=code, challenge_id=challenge.id, user_id=user_id,
                purpose=purpose, secret_hex=secret_hex,
            ),
        )
        if not correct:
            challenge.failed_attempts += 1
            if challenge.failed_attempts >= OTP_MAX_FAILED_ATTEMPTS:
                challenge.superseded_at = current_time
            _record_event(db, "OTP_FAILED", user_id=user_id, purpose=purpose,
                          challenge_id=challenge_id, reason="incorrect",
                          ip_address=ip_address, user_agent=user_agent)
            return OtpVerificationStatus.INVALID

        challenge.consumed_at = current_time
        if purpose == "registration":
            user.verified_at = current_time
            _record_event(db, "ACCOUNT_VERIFIED", user_id=user_id, purpose=purpose,
                          challenge_id=challenge_id, ip_address=ip_address, user_agent=user_agent)
        return OtpVerificationStatus.VERIFIED
