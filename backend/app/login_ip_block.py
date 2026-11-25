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

from app.login_security import CredentialCheck, LoginRequest, record_login_failure
from app.models import ActivityLog, IpBlock

IP_FAILURE_THRESHOLD = 10
IP_FAILURE_WINDOW = timedelta(minutes=10)
IP_BLOCK_DURATION = timedelta(minutes=10)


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


def record_ip_login_failure(db: Session, data: LoginRequest, *,
                            result: CredentialCheck, client_ip: str | None,
                            user_agent: str | None = None,
                            now: datetime | None = None) -> IpBlockStatus:
    """Record one genuine rejected credential check and enforce the IP limit.

    Caller must already hold this IP lock from lock_and_check_ip and must not
    separately call record_login_failure for this same attempt. Recheck the
    block under the same transaction lock; leave commit/rollback to caller.
    Do not call for CAPTCHA/CSRF/OTP failures or attempts rejected by a lock.
    Unknown accounts count exactly like wrong passwords for the IP rule.
    """
    if not isinstance(result, CredentialCheck) or result.accepted:
        raise ValueError('Expected a rejected credential check')
    ip = normalize_client_ip(client_ip)
    _lock_ip(db, ip)
    at = _clock(now)
    active = _active_block(db, ip, at)
    if active.blocked:
        return active
    agent = ''.join(c if c.isprintable() else ' ' for c in user_agent[:1024]) if user_agent else None
    record_login_failure(db, data, result=result, ip_address=ip,
                         user_agent=agent, occurred_at=at)
    # Flush the failure before the count, even with autoflush disabled.
    db.flush()
    start = at - IP_FAILURE_WINDOW
    count = db.scalar(select(func.count(ActivityLog.id)).where(
        ActivityLog.ip_address == ip,
        ActivityLog.event_type == 'LOGIN_FAILED',
        ActivityLog.created_at > start,
        ActivityLog.created_at <= at,
    )) or 0
    if count < IP_FAILURE_THRESHOLD:
        return IpBlockStatus()
    db.add(IpBlock(ip_address=ip, blocked_until=at + IP_BLOCK_DURATION,
                   failure_count=count, window_started_at=start, created_at=at))
    db.add(ActivityLog(event_type='IP_BLOCKED', ip_address=ip,
                       user_agent=agent, created_at=at,
                       details={'failure_count': count, 'window_seconds': 600,
                                'block_seconds': 600}))
    db.flush()
    return IpBlockStatus(int(IP_BLOCK_DURATION.total_seconds()), newly_blocked=True)
