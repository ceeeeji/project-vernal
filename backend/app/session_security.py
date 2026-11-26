"""Phase 3E: internal session lifecycle; no public routes yet.

All operations use a caller-owned transaction. Only send a cookie after commit.
Authenticated writes (including logout and activity refresh) must also validate
session-bound CSRF; passive polling must not extend idle expiration.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.login_otp import verify_login_otp
from app.login_lockout import reset_after_completed_login
from app.login_ip_block import normalize_client_ip
from app.models import ActivityLog, SecuritySession, User
from app.security_policy import NORMAL_TIMERS, SecurityTimers
from app.otp_security import OtpVerificationStatus, _key_bytes

SESSION_COOKIE = 'vernal_session'
SESSION_COOKIE_PATH = '/api'
SESSION_CSRF_COOKIE = 'vernal_session_csrf_sig'
SESSION_IDLE_TIMEOUT = timedelta(seconds=NORMAL_TIMERS.session_idle_seconds)
_TOKEN = re.compile(r'[A-Za-z0-9_-]{43}', re.ASCII)
_CSRF_MAX_AGE = 3600


@dataclass(frozen=True, repr=False)
class SessionInfo:
    session_id: UUID
    user_id: UUID
    role: str
    idle_expires_at: datetime


@dataclass(frozen=True, repr=False)
class CompletedLogin:
    status: OtpVerificationStatus
    token: str | None = None
    session: SessionInfo | None = None


def _require_transaction(db: Session) -> None:
    if not db.in_transaction():
        raise RuntimeError('A caller-managed transaction is required')


def _clock(now: datetime | None) -> datetime:
    at = datetime.now(timezone.utc) if now is None else now
    if at.tzinfo is None or at.utcoffset() is None:
        raise ValueError('Session timestamp must be timezone-aware')
    return at.astimezone(timezone.utc)


def _stored(db: Session, value: datetime) -> datetime:
    if value.tzinfo is None and db.get_bind().dialect.name == 'sqlite':
        return value.replace(tzinfo=timezone.utc)
    return _clock(value)


def _digest(token: str | None) -> str | None:
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return None
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def _agent(value: str | None) -> str | None:
    return ''.join(c if c.isprintable() else ' ' for c in value[:1024]) if value else None


def _lock_session(db: Session, token: str | None) -> tuple[SecuritySession, User] | None:
    digest = _digest(token)
    if digest is None:
        return None
    # Lock order: user before session. Future password recovery must follow
    # IP -> account state -> user -> OTP/session, never the inverse.
    owner = db.scalar(select(SecuritySession.user_id).where(SecuritySession.token_digest == digest))
    if owner is None:
        return None
    user = db.scalar(select(User).where(User.id == owner).with_for_update()
                     .execution_options(populate_existing=True))
    if user is None or user.verified_at is None or user.role not in ('user', 'admin'):
        return None
    row = db.scalar(select(SecuritySession).where(SecuritySession.token_digest == digest,
                    SecuritySession.user_id == owner).with_for_update()
                    .execution_options(populate_existing=True))
    return (row, user) if row is not None else None


def _info(db: Session, row: SecuritySession, user: User) -> SessionInfo:
    return SessionInfo(row.id, user.id, user.role, _stored(db, row.idle_expires_at))


def complete_login(db: Session, *, challenge_id: UUID, code: str, secret_hex: str,
                   client_ip: str | None, user_agent: str | None = None,
                   previous_token: str | None = None, now: datetime | None = None,
                   timers: SecurityTimers = NORMAL_TIMERS) -> CompletedLogin:
    """Consume login OTP, reset failures, create session and log success atomically.

    Caller checks CSRF first and commits even on invalid OTP status (attempts
    must persist). On an exception roll back. Never expose token in JSON/logs;
    only set the session cookie after the database commit succeeds.
    """
    _require_transaction(db)
    checked = verify_login_otp(db, challenge_id=challenge_id, code=code, secret_hex=secret_hex,
                               client_ip=client_ip, user_agent=user_agent, now=now)
    if checked.status is not OtpVerificationStatus.VERIFIED or checked.account_id is None:
        return CompletedLogin(checked.status)
    # verify_login_otp holds IP/account/user locks until transaction end.
    at = _clock(now)
    user = db.get(User, checked.account_id)
    if user is None or user.verified_at is None or user.role not in ('user', 'admin'):
        raise RuntimeError('Account unavailable')
    reset_after_completed_login(db, user.id, now=at)
    # Replace a prior session for this same user, if supplied. Do not revoke
    # unrelated accounts or other devices. Always mint a fresh random token.
    old_digest = _digest(previous_token)
    if old_digest is not None:
        old = db.scalar(select(SecuritySession).where(SecuritySession.user_id == user.id,
                        SecuritySession.token_digest == old_digest).with_for_update()
                        .execution_options(populate_existing=True))
        if old is not None and old.revoked_at is None:
            old.revoked_at = at
    token = secrets.token_urlsafe(32)
    row = SecuritySession(user_id=user.id, token_digest=_digest(token), created_at=at,
                          last_activity_at=at, idle_expires_at=at+timedelta(seconds=timers.session_idle_seconds))
    db.add(row)
    db.flush()
    db.add(ActivityLog(event_type='LOGIN_SUCCESS', user_id=user.id,
                       ip_address=normalize_client_ip(client_ip), user_agent=_agent(user_agent),
                       details={'flow': 'login'}, created_at=at))
    return CompletedLogin(checked.status, token, _info(db, row, user))


def check_session(db: Session, token: str | None, *, touch: bool = False,
                  now: datetime | None = None, timers: SecurityTimers = NORMAL_TIMERS) -> SessionInfo | None:
    """Validate current DB state. Only explicit user activity should touch.

    No IP-ban checks here: bans restrict new authentication, not established
    sessions. Read role from the current user record, never a client claim.
    For protected mutations retain this transaction through the operation.
    """
    _require_transaction(db)
    pair = _lock_session(db, token)
    if pair is None:
        return None
    row, user = pair
    at = _clock(now)
    if row.revoked_at is not None or _stored(db, row.idle_expires_at) <= at:
        return None
    if touch and at >= _stored(db, row.last_activity_at):
        row.last_activity_at = at
        row.idle_expires_at = at + timedelta(seconds=timers.session_idle_seconds)
    return _info(db, row, user)


def revoke_session(db: Session, token: str | None, *, now: datetime | None = None) -> bool:
    """Idempotent logout. Caller validates bound CSRF and clears cookie after commit."""
    _require_transaction(db)
    pair = _lock_session(db, token)
    if pair is None:
        return False
    row, user = pair
    if row.revoked_at is not None:
        return False
    at = _clock(now)
    row.revoked_at = at
    db.add(ActivityLog(event_type='LOGOUT', user_id=user.id, details={}, created_at=at))
    return True


def set_session_cookie(response: Response, token: str, *, settings: Settings) -> None:
    if _digest(token) is None:
        raise ValueError('Invalid session token')
    response.set_cookie(SESSION_COOKIE, token, httponly=True,
                        secure=settings.app_env.lower() != 'development',
                        samesite='lax', path=SESSION_COOKIE_PATH)
    # No persistent Max-Age: PostgreSQL owns idle expiration; the cookie alone
    # never authorizes a request. Clear any CSRF signature from a prior session.
    response.delete_cookie(SESSION_CSRF_COOKIE, path=SESSION_COOKIE_PATH, httponly=True,
                           secure=settings.app_env.lower() != 'development', samesite='lax')
    response.headers['Cache-Control'] = 'no-store'


def clear_session_cookies(response: Response, *, settings: Settings) -> None:
    for name in (SESSION_COOKIE, SESSION_CSRF_COOKIE):
        response.delete_cookie(name, path=SESSION_COOKIE_PATH, httponly=True,
                               secure=settings.app_env.lower() != 'development', samesite='lax')
    response.headers['Cache-Control'] = 'no-store'


def _csrf_signature(token: str, session_token: str, settings: Settings) -> str:
    if settings.otp_hmac_key is None or _digest(session_token) is None:
        raise ValueError('Session CSRF unavailable')
    key = _key_bytes(settings.otp_hmac_key.get_secret_value())
    return hmac.new(key, f'vernal-session-csrf-v1|{_digest(session_token)}|{token}'.encode(),
                    hashlib.sha256).hexdigest()


def issue_session_csrf(response: Response, session_token: str, *, settings: Settings) -> str:
    """Call only after checking a live session; distinct from pre-login CSRF."""
    token = f'{int(time.time())}.{secrets.token_urlsafe(32)}'
    signature = _csrf_signature(token, session_token, settings)
    response.set_cookie(SESSION_CSRF_COOKIE, signature, httponly=True,
                        secure=settings.app_env.lower() != 'development', samesite='lax',
                        path=SESSION_COOKIE_PATH, max_age=_CSRF_MAX_AGE)
    response.headers['Cache-Control'] = 'no-store'
    return token


def session_csrf_is_valid(request: Request, *, settings: Settings) -> bool:
    token = request.headers.get('X-CSRF-Token')
    signature = request.cookies.get(SESSION_CSRF_COOKIE)
    session_token = request.cookies.get(SESSION_COOKIE)
    if not token or not signature or not re.fullmatch(r'[0-9a-f]{64}', signature) or _digest(session_token) is None:
        return False
    match = re.fullmatch(r'([0-9]{1,12})\.([A-Za-z0-9_-]{43})', token, re.ASCII)
    if match is None or not -30 <= time.time()-int(match[1]) <= _CSRF_MAX_AGE:
        return False
    try:
        return hmac.compare_digest(_csrf_signature(token, session_token, settings), signature)
    except (ValueError, RuntimeError):
        return False
