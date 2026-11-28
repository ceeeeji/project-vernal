"""Phase 3B: internal account lockout state machine. No HTTP routes.

Callers must use a single transaction and obtain the account-state row lock
before verifying credentials or OTP; do not expose this account-specific state
as an unauthenticated response. The IP/unknown-account policy comes later.
"""
from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AccountSecurityState, ActivityLog, User
from app.security_policy import NORMAL_TIMERS, SecurityTimers

_THRESHOLDS = {3: 1, 6: 2, 9: 3}
_MAX_INTEGER = 2**31 - 1


class LockoutStateError(RuntimeError):
    """Inconsistent account state: caller must fail closed, not recreate it."""


@dataclass(frozen=True, repr=False)
class PendingLockoutAlert:
    user_id: UUID
    recipient: str
    tier: int
    failed_attempts: int
    occurred_at: datetime
    ip_address: str | None
    user_agent: str | None
    lockout_seconds: int


@dataclass(frozen=True, repr=False)
class LockoutStatus:
    failed_attempts: int
    tier: int
    retry_after_seconds: int
    show_forgot_password: bool
    alert: PendingLockoutAlert | None = None

    @property
    def locked(self) -> bool:
        return self.retry_after_seconds > 0


def _utc(value: datetime, db: Session) -> datetime:
    # SQLite drops timezone information in the disposable test database only.
    if value.tzinfo is None:
        if db.get_bind().dialect.name == "sqlite":
            return value.replace(tzinfo=timezone.utc)
        raise LockoutStateError("Invalid account lockout timestamp")
    return value.astimezone(timezone.utc)


def _clock(db: Session, now: datetime | None) -> datetime:
    return _utc(now if now is not None else datetime.now(timezone.utc), db)


def _lock_state(db: Session, account_id: UUID) -> AccountSecurityState:
    # The lock is held through caller commit/rollback, not only this function.
    # populate_existing avoids using an older value from the identity map.
    state = db.execute(
        select(AccountSecurityState)
        .where(AccountSecurityState.user_id == account_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if state is None:
        raise LockoutStateError("Account security state unavailable")
    return state


def _status(db: Session, state: AccountSecurityState, now: datetime,
            alert: PendingLockoutAlert | None = None) -> LockoutStatus:
    remaining = 0
    if state.locked_until is not None:
        remaining = max(0, math.ceil((_utc(state.locked_until, db) - now).total_seconds()))
    return LockoutStatus(state.consecutive_failures, state.lockout_tier, remaining,
                         state.consecutive_failures >= 2, alert)


def lock_and_check_account(db: Session, account_id: UUID, *,
                           now: datetime | None = None) -> LockoutStatus:
    """Lock before authentication and retain lock until transaction ends."""
    state = _lock_state(db, account_id)
    return _status(db, state, _clock(db, now))


def _safe_ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def _safe_agent(value: str | None) -> str | None:
    if not value:
        return None
    return ''.join(c if c.isprintable() else ' ' for c in value[:1024])


def record_account_failure(db: Session, account_id: UUID | None, *,
                           ip_address: str | None = None,
                           user_agent: str | None = None,
                           now: datetime | None = None,
                           timers: SecurityTimers = NORMAL_TIMERS,
                           fresh_cycle: bool = False) -> LockoutStatus | None:
    """Record one actual credential/security-answer failure, not CAPTCHA.

    None denotes an unknown account; do not create a state or send an alert.
    Caller records LOGIN_FAILED separately for IP/monitoring purposes.
    A pending alert may be delivered only after this transaction commits.
    """
    if account_id is None:
        return None
    state = _lock_state(db, account_id)
    at = _clock(db, now)
    before = _status(db, state, at)
    if before.locked:
        return before  # Do not prolong a currently active lockout.
    state.consecutive_failures = min(state.consecutive_failures + 1, _MAX_INTEGER)
    state.updated_at = at
    state.locked_until = None
    count = state.consecutive_failures
    threshold = _THRESHOLDS.get(count)
    # Design decision beyond the explicit 3/6/9 requirements: after tier 3,
    # each further genuine failure normally incurs the tier-three duration, with no repeat tier email.
    if threshold is None and count > 9:
        if fresh_cycle:
            # Preserve cumulative account failures and the original 3/6/9
            # tiers, but after tier 3 require three additional failures for
            # each repeat ban in the development profile. The append-only
            # log gives the last charged count even for older demo data.
            last = db.scalar(select(ActivityLog.details).where(
                ActivityLog.user_id == account_id,
                ActivityLog.event_type.in_(("LOCKOUT_TIER_3", "ACCOUNT_LOCKOUT_REAPPLIED")),
            ).order_by(ActivityLog.created_at.desc(), ActivityLog.id.desc()).limit(1))
            baseline = last.get("failed_attempts") if isinstance(last, dict) else None
            # Missing or inconsistent history: retain the conservative lock.
            if (not isinstance(baseline, int) or not 9 <= baseline < count
                    or count - baseline >= 3):
                threshold = 3
        else:
            threshold = 3
    if threshold is None:
        return _status(db, state, at)
    tier = threshold
    seconds = getattr(timers, f"lockout_tier{tier}_seconds")
    first_reach = tier > state.lockout_tier
    state.lockout_tier = max(tier, state.lockout_tier)
    state.locked_until = at + timedelta(seconds=seconds)
    ip, agent = _safe_ip(ip_address), _safe_agent(user_agent)
    db.add(ActivityLog(event_type=f"LOCKOUT_TIER_{tier}" if first_reach else "ACCOUNT_LOCKOUT_REAPPLIED",
                       user_id=account_id, ip_address=ip, user_agent=agent,
                       details={"tier": tier, "failed_attempts": count, "lockout_seconds": seconds},
                       created_at=at))
    alert = None
    if first_reach or fresh_cycle:
        # In the three-attempt demo, notify once per new account lockout.
        # Normal mode retains the existing once-per-tier anti-spam policy.
        # Only a verified email is a trusted account-owner destination.
        user = db.execute(select(User.email, User.verified_at).where(User.id == account_id)).one()
        if user.verified_at is not None:
            alert = PendingLockoutAlert(account_id, user.email, tier, count, at, ip, agent, seconds)
    return _status(db, state, at, alert)


def reset_after_completed_login(db: Session, account_id: UUID, *,
                                now: datetime | None = None) -> None:
    """Only the future orchestrator may call after successful login OTP.

    Caller must recheck lockout and verify/consume OTP in the same transaction.
    A correct password alone does not reset counters or establish a session.
    """
    state = _lock_state(db, account_id)
    at = _clock(db, now)
    if _status(db, state, at).locked:
        raise LockoutStateError("Account is locked")
    state.consecutive_failures = 0
    state.lockout_tier = 0
    state.locked_until = None
    state.updated_at = at
