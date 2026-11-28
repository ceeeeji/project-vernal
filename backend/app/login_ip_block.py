"""Phase 3C: persistent IP blocking for failed login credentials.

Internal service only. Acquire the IP transaction lock before account locks,
credential checks or other writes. Never authorize a login using this alone.
"""
from __future__ import annotations

import hashlib
import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import BigInteger, cast, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.login_security import CredentialCheck, LoginRequest, record_login_failure
from app.models import ActivityLog, IpBlock
from app.security_policy import NORMAL_TIMERS, NORMAL_IP_FAILURE_THRESHOLD, SecurityPolicySnapshot, SecurityTimers

IP_FAILURE_THRESHOLD = NORMAL_IP_FAILURE_THRESHOLD
IP_FAILURE_WINDOW = timedelta(seconds=NORMAL_TIMERS.ip_failure_window_seconds)
IP_BLOCK_DURATION = timedelta(seconds=NORMAL_TIMERS.ip_block_seconds)


def effective_ip_failure_threshold(settings: Settings, policy: SecurityPolicySnapshot) -> int:
    """Never apply a reduced threshold outside active, permitted development demo mode."""
    return policy.ip_failure_threshold if policy.available and policy.enabled else IP_FAILURE_THRESHOLD


class IpPolicyError(RuntimeError):
    """Fail closed: missing client identity, unsupported DB or invalid clock."""


@dataclass(frozen=True, repr=False)
class IpBlockStatus:
    retry_after_seconds: int = 0
    newly_blocked: bool = False

    @property
    def blocked(self) -> bool:
        return self.retry_after_seconds > 0


def normalize_client_ip(value: str | None) -> str:
    """Canonical address only, not a forwarded-header list, port or subnet."""
    if not isinstance(value, str) or not value or '%' in value:
        raise IpPolicyError('Client IP unavailable')
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise IpPolicyError('Client IP unavailable') from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def _advisory_key(ip: str) -> int:
    # Deterministic across worker processes; a rare collision merely serializes
    # two unrelated IPs. No per-process Python hash, no SQL string interpolation.
    packed = ipaddress.ip_address(ip).packed
    return int.from_bytes(hashlib.blake2b(b'vernal:login-ip:v1:' + packed,
                                          digest_size=8).digest(), 'big', signed=True)


def _lock_statement(ip: str):
    return select(func.pg_advisory_xact_lock(cast(_advisory_key(ip), BigInteger)))


def _lock_ip(db: Session, ip: str) -> None:
    dialect = db.get_bind().dialect.name
    if dialect == 'postgresql':
        # A fresh snapshot after waiting on the advisory lock is essential.
        # The production engine uses PostgreSQL's default READ COMMITTED.
        if db.connection().get_isolation_level() != 'READ COMMITTED':
            raise IpPolicyError('Unsupported IP policy transaction isolation')
        if db.connection().get_execution_options().get('isolation_level') == 'AUTOCOMMIT':
            raise IpPolicyError('IP policy requires a database transaction')
        db.execute(_lock_statement(ip))
    elif dialect != 'sqlite':
        raise IpPolicyError('Unsupported IP policy database')
    # SQLite is used solely for sequential disposable unit tests. It does not
    # emulate PostgreSQL advisory locks or provide a supported production mode.


def _clock(now: datetime | None) -> datetime:
    value = now if now is not None else datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise IpPolicyError('Invalid IP policy timestamp')
    return value.astimezone(timezone.utc)


def _active_block(db: Session, ip: str, at: datetime) -> IpBlockStatus:
    expiry = db.scalar(select(IpBlock.blocked_until).where(
        IpBlock.ip_address == ip, IpBlock.blocked_until > at,
    ).order_by(IpBlock.blocked_until.desc()).limit(1))
    if expiry is None:
        return IpBlockStatus()
    if expiry.tzinfo is None:
        if db.get_bind().dialect.name != 'sqlite':
            raise IpPolicyError('Invalid stored IP block timestamp')
        expiry = expiry.replace(tzinfo=timezone.utc)
    return IpBlockStatus(max(0, math.ceil((expiry - at).total_seconds())))


def lock_and_check_ip(db: Session, client_ip: str | None, *,
                      now: datetime | None = None) -> IpBlockStatus:
    """Check before any account-specific work; hold lock until commit/rollback.

    The caller must stop authentication when blocked, and must derive the IP
    from the trusted transport (not an arbitrary X-Forwarded-For header).
    """
    ip = normalize_client_ip(client_ip)
    _lock_ip(db, ip)
    return _active_block(db, ip, _clock(now))


def _failure_window(db: Session, ip: str, at: datetime, timers: SecurityTimers,
                    *, fresh_cycle: bool = False) -> tuple[datetime, datetime | None]:
    start = at - timedelta(seconds=timers.ip_failure_window_seconds)
    if not fresh_cycle:
        return start, None
    # An expired ban has already charged its failures. In the 3-attempt
    # development profile, begin a fresh allowance at its expiry, not at
    # the start of the rolling window. Never delete historical audit rows.
    expiry = db.scalar(select(func.max(IpBlock.blocked_until)).where(
        IpBlock.ip_address == ip, IpBlock.blocked_until <= at))
    if expiry is not None and expiry.tzinfo is None:
        if db.get_bind().dialect.name != 'sqlite':
            raise IpPolicyError('Invalid stored IP block timestamp')
        expiry = expiry.replace(tzinfo=timezone.utc)
    return start, expiry


def _failure_count(db: Session, ip: str, at: datetime, timers: SecurityTimers,
                   *, fresh_cycle: bool = False) -> int:
    start, expiry = _failure_window(db, ip, at, timers, fresh_cycle=fresh_cycle)
    query = select(func.count(ActivityLog.id)).where(
        ActivityLog.ip_address == ip,
        ActivityLog.event_type.in_(("LOGIN_FAILED", "RESET_ANSWER_FAILED")),
        ActivityLog.created_at > start,
        ActivityLog.created_at <= at,
    )
    # A genuine new failure exactly at the expiry instant counts.
    if expiry is not None:
        query = query.where(ActivityLog.created_at >= expiry)
    return db.scalar(query) or 0


def ip_failures_remaining(db: Session, client_ip: str | None, *,
                          timers: SecurityTimers, failure_threshold: int,
                          fresh_cycle: bool = False) -> int:
    """IP-wide only; never consult account state. Caller holds IP transaction lock."""
    ip = normalize_client_ip(client_ip)
    return max(0, failure_threshold - _failure_count(
        db, ip, _clock(None), timers, fresh_cycle=fresh_cycle and failure_threshold == 3))


def record_ip_login_failure(db: Session, data: LoginRequest, *,
                            result: CredentialCheck, client_ip: str | None,
                            user_agent: str | None = None,
                            now: datetime | None = None,
                            timers: SecurityTimers = NORMAL_TIMERS,
                            flow: str = "login",
                            failure_threshold: int = IP_FAILURE_THRESHOLD,
                            fresh_cycle: bool = False) -> IpBlockStatus:
    """Record one genuine rejected credential check and enforce the IP limit.

    Caller must already hold this IP lock from lock_and_check_ip and must not
    separately call record_login_failure for this same attempt. Recheck the
    block under the same transaction lock; leave commit/rollback to caller.
    Do not call for CAPTCHA/CSRF/OTP failures or requests rejected without
    a credential check. Wrong credentials during account lockout still count
    toward the IP threshold, without changing the account lockout.
    Unknown accounts count exactly like wrong passwords for the IP rule.
    """
    if not isinstance(failure_threshold, int) or not 3 <= failure_threshold <= IP_FAILURE_THRESHOLD:
        raise ValueError('Invalid IP failure threshold')
    if not isinstance(result, CredentialCheck) or result.accepted:
        raise ValueError('Expected a rejected credential check')
    ip = normalize_client_ip(client_ip)
    _lock_ip(db, ip)
    at = _clock(now)
    active = _active_block(db, ip, at)
    if active.blocked:
        return active
    agent = ''.join(c if c.isprintable() else ' ' for c in user_agent[:1024]) if user_agent else None
    if flow == 'password_reset':
        db.add(ActivityLog(event_type='RESET_ANSWER_FAILED', username_typed=data.username,
                           user_id=result.account_id, ip_address=ip, user_agent=agent,
                           created_at=at, details={'flow': flow}))
    elif flow == 'password_change':
        db.add(ActivityLog(event_type='LOGIN_FAILED', username_typed=data.username,
                           user_id=result.account_id, ip_address=ip, user_agent=agent,
                           created_at=at, details={'flow': flow}))
    elif flow == 'login':
        record_login_failure(db, data, result=result, ip_address=ip,
                             user_agent=agent, occurred_at=at)
    else:
        raise ValueError('Unsupported failure flow')
    # Flush the failure before the count, even with autoflush disabled.
    db.flush()
    fresh_cycle = fresh_cycle and failure_threshold == 3
    start, expiry = _failure_window(db, ip, at, timers, fresh_cycle=fresh_cycle)
    count = _failure_count(db, ip, at, timers, fresh_cycle=fresh_cycle)
    if expiry is not None:
        start = max(start, expiry)
    if count < failure_threshold:
        return IpBlockStatus()
    db.add(IpBlock(ip_address=ip, blocked_until=at + timedelta(seconds=timers.ip_block_seconds),
                   failure_count=count, window_started_at=start, created_at=at))
    db.add(ActivityLog(event_type='IP_BLOCKED', ip_address=ip,
                       user_agent=agent, created_at=at,
                       details={'failure_count': count, 'window_seconds': timers.ip_failure_window_seconds,
                                'block_seconds': timers.ip_block_seconds}))
    db.flush()
    return IpBlockStatus(timers.ip_block_seconds, newly_blocked=True)
