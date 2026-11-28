"""Public login endpoints. All authentication decisions are server-side."""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response, Header
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import Settings
from app.security_policy import read_security_policy, SecurityPolicyUnavailable, NORMAL_TIMERS
from app.csrf import reject_csrf
from app.database import get_engine
from app.login_ip_block import effective_ip_failure_threshold, ip_failures_remaining, IpPolicyError, lock_and_check_ip, normalize_client_ip, record_ip_login_failure
from app.login_lockout import LockoutStateError, lock_and_check_account, record_account_failure
from app.login_otp import issue_login_otp, resend_login_otp, verify_login_resend_captcha
from app.login_security import (LoginRequest, CredentialCheck, LOGIN_FAILURE_MESSAGE, CAPTCHA_FAILURE_MESSAGE,
                                check_login_credentials, record_login_failure, verify_login_captcha)
from app.models import ActivityLog, User
from app.login_security import login_identifier_filter
from app.otp_mailer import OtpMailError, send_otp_email
from app.otp_security import OtpIssueError, OtpVerificationStatus
from app.registration_api import get_db, get_settings, require_csrf, _secret
from app.registration_responses import (AuthErrorResponse, SafeValidationResponse, CsrfResponse, MessageResponse,
                                        RegistrationCreatedResponse, RegistrationResentResponse, CSRF_DESCRIPTION)
from app.security_alerts import deliver_committed_alert
from app.session_security import (SESSION_COOKIE, check_session, clear_session_cookies, complete_login,
                                  issue_session_csrf, revoke_session, session_csrf_is_valid, set_session_cookie)

router = APIRouter(prefix='/api/auth', tags=['login and sessions'])
logger = logging.getLogger('uvicorn.error.vernal')
UNAVAILABLE = 'Authentication is temporarily unavailable. Please try again.'
OTP_INVALID = 'Invalid, expired, or already used verification code.'
SESSION_INVALID = 'Session expired or unavailable. Please sign in.'

class LoginVerifyRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
    challenge_id: UUID
    otp: str = Field(max_length=32, repr=False, description='Six-digit code as a string; preserve leading zeroes.')

class LoginResendRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)
    challenge_id: UUID
    captcha_token: str | None = Field(default=None, max_length=8192, repr=False,
                                     description='Fresh CAPTCHA token; Turnstile action login_resend.')

class SessionResponse(BaseModel):
    username: str
    role: Literal['user', 'admin']
    idle_expires_at: datetime

class LoginCompletedResponse(SessionResponse):
    message: str

ERRORS = {
    400: {'model': AuthErrorResponse, 'description': 'Invalid CAPTCHA or verification request.'},
    401: {'model': AuthErrorResponse, 'description': 'Generic authentication failure or expired session.'},
    403: {'model': AuthErrorResponse, 'description': 'CSRF validation failed.'},
    429: {'model': AuthErrorResponse, 'description': 'IP restriction or OTP rate limit.',
          'headers': {'Retry-After': {'schema': {'type': 'integer'}, 'description': 'Seconds to wait, if supplied.'}}},
    422: {'model': SafeValidationResponse, 'description': 'Input validation failed; submitted values omitted.'},
    503: {'model': AuthErrorResponse, 'description': 'Authentication service unavailable.'},
}
SESSION_DESCRIPTION = ('Requires the HttpOnly vernal_session cookie. Use credentials: include. '
                       'For POSTs, first GET /api/auth/session-csrf and send its token in X-CSRF-Token '
                       'with the matching session CSRF cookie. Pre-login CSRF does not authorize session writes.')


def _meta(request):
    return {'client_ip': normalize_client_ip(request.client.host if request.client else None),
            'user_agent': ''.join(c if c.isprintable() else ' ' for c in request.headers.get('user-agent','')[:1024])}


def _block(db, ip):
    state = lock_and_check_ip(db, ip)
    if state.blocked:
        raise HTTPException(429, 'Too many attempts. Please try again later.', headers={'Retry-After': str(state.retry_after_seconds)})


def _unavailable():
    # Do not log exceptions, SQL, submitted values or traceback.
    logger.warning('LOGIN_SERVICE_UNAVAILABLE')
    return HTTPException(503, UNAVAILABLE)


def _otp_error(exc):
    if exc.reason in ('cooldown','rate_limited'):
        return HTTPException(429, 'Please wait before requesting another code.',
                             headers={'Retry-After': str(exc.retry_after_seconds)} if exc.retry_after_seconds else None)
    return HTTPException(400, OTP_INVALID)


def _alert_after_commit(alert, settings):
    try:
        deliver_committed_alert(alert, settings=settings, reset_url=settings.password_reset_url,
                                session_factory=lambda: Session(get_engine()))
    except Exception:
        # Alert transport/audit failures must not leak details or undo authentication state.
        logger.warning('LOCKOUT_ALERT_DELIVERY_UNAVAILABLE')


def _login(db, data, settings, meta, captcha_ok, tasks):
    alert = None
    failure = None
    try:
        with db.begin():
            policy = read_security_policy(db, settings)
            timers = policy.timers
            _block(db, meta['client_ip'])
            if not captcha_ok:
                record_login_failure(db, data, result=None, ip_address=meta['client_ip'], user_agent=meta['user_agent'])
                failure = (400, CAPTCHA_FAILURE_MESSAGE, None)
            else:
                # Acquire account state then user row before checking the hash. Unknown usernames
                # still take the dummy Argon2id path. Never return account-specific timers.
                account_id = db.scalar(select(User.id).where(login_identifier_filter(data.username)))
                locked = False
                if account_id is not None:
                    locked = lock_and_check_account(db, account_id).locked
                    db.scalar(select(User.id).where(User.id == account_id).with_for_update())
                result = check_login_credentials(db, data)
                # A concurrent new registration (or future username change) cannot authenticate
                # without the corresponding account/user locks.
                if result.account_id != account_id and result.account_id is not None:
                    raise LockoutStateError('Concurrent account change')
                if not result.accepted or locked:
                    threshold = effective_ip_failure_threshold(settings, policy)
                    failure = (401, LOGIN_FAILURE_MESSAGE, None)
                    # Count actual rejected credentials even during a lockout, but do not extend
                    # the account lock. This avoids an IP-counter side channel for wrong passwords.
                    if not result.accepted:
                        ip_status = record_ip_login_failure(db, data, result=result, timers=timers, failure_threshold=threshold, fresh_cycle=policy.fresh_attempt_cycle, **meta)
                        if not locked:
                            status = record_account_failure(db, result.account_id, ip_address=meta['client_ip'], user_agent=meta['user_agent'], timers=timers, fresh_cycle=policy.fresh_attempt_cycle)
                            alert = status.alert if status else None
                        if ip_status.blocked:
                            failure = (429, 'Too many attempts. Please try again later.', {'Retry-After': str(ip_status.retry_after_seconds)})
                    if failure[0] == 401:
                        remaining = ip_failures_remaining(db, meta['client_ip'], timers=timers, failure_threshold=threshold, fresh_cycle=policy.fresh_attempt_cycle)
                        failure = (401, LOGIN_FAILURE_MESSAGE, {'X-IP-Attempts-Remaining': str(remaining)})
                else:
                    result_otp = issue_login_otp(db, credentials=result, secret_hex=_secret(settings),
                        deliver=lambda *args: send_otp_email(*args, settings=settings), timers=timers, **meta)
        if alert is not None:
            tasks.add_task(_alert_after_commit, alert, settings)
        if failure:
            status, detail, headers = failure
            return JSONResponse(status_code=status, content={'detail':detail}, headers=headers, background=tasks)
        return {'message':'Verification code sent.', 'challenge_id':result_otp.challenge_id,
                'expires_at':result_otp.expires_at, 'next_resend_at':result_otp.next_resend_at}
    except OtpIssueError as exc:
        raise _otp_error(exc) from None
    except (SQLAlchemyError, OtpMailError, LockoutStateError, IpPolicyError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None


@router.post('/login', status_code=200, response_model=RegistrationCreatedResponse, responses={**ERRORS, 401: {**ERRORS[401], 'headers': {'X-IP-Attempts-Remaining': {'schema': {'type': 'integer', 'minimum': 0}, 'description': 'Remaining failed credential checks before the IP limit, not account state.'}}}},
             dependencies=[Depends(require_csrf)], description=CSRF_DESCRIPTION +
             ' Turnstile action login. Correct password only issues an OTP challenge; no session yet. Use the returned timestamps, which follow the effective security policy. '
             'Unknown, incorrect, unverified and locked accounts use a generic 401. Show recovery after two generic failures locally; do not use client counters for enforcement.')
async def login(data: LoginRequest, request: Request, tasks: BackgroundTasks,
                db: Session=Depends(get_db), settings: Settings=Depends(get_settings)):
    try:
        meta = _meta(request)
    except IpPolicyError:
        raise _unavailable() from None
    captcha_ok = await verify_login_captcha(data, settings=settings)
    return await run_in_threadpool(_login, db, data, settings, meta, captcha_ok, tasks)


def _resend(db, data, settings, meta, captcha_ok):
    try:
        with db.begin():
            timers = read_security_policy(db, settings).timers
            _block(db, meta['client_ip'])
            if not captcha_ok:
                db.add(ActivityLog(event_type='CAPTCHA_FAILED', ip_address=meta['client_ip'], user_agent=meta['user_agent'], details={'flow':'login_resend'}))
            else:
                r = resend_login_otp(db, challenge_id=data.challenge_id, secret_hex=_secret(settings),
                    deliver=lambda *args: send_otp_email(*args, settings=settings), timers=timers, **meta)
        if not captcha_ok:
            raise HTTPException(400, CAPTCHA_FAILURE_MESSAGE)
        return {'message':'A new verification code has been sent.', 'challenge_id':r.challenge_id,
                'expires_at':r.expires_at,'next_resend_at':r.next_resend_at,
                'resends_remaining_in_window':r.resends_remaining_in_window}
    except OtpIssueError as exc:
        raise _otp_error(exc) from None
    except (SQLAlchemyError, OtpMailError, LockoutStateError, IpPolicyError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None


@router.post('/resend-login-otp', response_model=RegistrationResentResponse, responses=ERRORS,
             dependencies=[Depends(require_csrf)], description=CSRF_DESCRIPTION +
             ' Fresh Turnstile action login_resend. Replace the challenge ID after success. Expired/exhausted challenges require login again.')
async def resend(data: LoginResendRequest, request: Request, db: Session=Depends(get_db), settings: Settings=Depends(get_settings)):
    try:
        meta = _meta(request)
    except IpPolicyError:
        raise _unavailable() from None
    ok = await verify_login_resend_captcha(data.captcha_token, settings=settings)
    return await run_in_threadpool(_resend, db, data, settings, meta, ok)


def _session_body(db, info):
    username = db.scalar(select(User.username).where(User.id == info.user_id))
    if username is None:
        raise LockoutStateError('Account unavailable')
    return {'username':username, 'role':info.role, 'idle_expires_at':info.idle_expires_at}


@router.post('/verify-login', response_model=LoginCompletedResponse, responses={**ERRORS,
    200:{'description':'OTP verified; session set only in HttpOnly cookie.', 'headers':{'Set-Cookie':{'schema':{'type':'string'},'description':'vernal_session; HttpOnly; SameSite=Lax; Path=/api; Secure outside development.'}}}},
    dependencies=[Depends(require_csrf)], description=CSRF_DESCRIPTION + ' Verify OTP and create session atomically. Never returns the session token in JSON.')
def verify(data: LoginVerifyRequest, request: Request, response: Response, db: Session=Depends(get_db), settings: Settings=Depends(get_settings)):
    try:
        meta = _meta(request)
        with db.begin():
            timers = read_security_policy(db, settings).timers
            _block(db, meta['client_ip'])
            r = complete_login(db, challenge_id=data.challenge_id, code=data.otp, secret_hex=_secret(settings),
                               previous_token=request.cookies.get(SESSION_COOKIE), timers=timers, **meta)
            body = _session_body(db, r.session) if r.session is not None else None
        if r.status is not OtpVerificationStatus.VERIFIED or r.token is None or body is None:
            raise HTTPException(400, OTP_INVALID)
        set_session_cookie(response, r.token, settings=settings)
        return {'message':'Signed in successfully.', **body}
    except OtpIssueError as exc:
        raise _otp_error(exc) from None
    except (SQLAlchemyError, LockoutStateError, IpPolicyError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None


def require_session_csrf(request: Request, db: Session=Depends(get_db), settings: Settings=Depends(get_settings),
                         csrf_header: str | None=Header(default=None, alias='X-CSRF-Token')):
    if not session_csrf_is_valid(request, settings=settings):
        reject_csrf(db, request)


def _get_session(db, request, *, touch=False, timers=NORMAL_TIMERS):
    info = check_session(db, request.cookies.get(SESSION_COOKIE), touch=touch, timers=timers)
    if info is None:
        raise HTTPException(401, SESSION_INVALID)
    return info


@router.get('/me', response_model=SessionResponse, responses=ERRORS,
            description='Read current authenticated username, database role and idle deadline. Passive; never extends timeout.')
def me(request: Request, db: Session=Depends(get_db)):
    try:
        with db.begin():
            return _session_body(db, _get_session(db, request))
    except (SQLAlchemyError, LockoutStateError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None


@router.get('/session-csrf', response_model=CsrfResponse, responses=ERRORS,
            description='Issue session-bound CSRF token and signature cookie for authenticated POSTs. Passive; does not extend session.')
def session_csrf(request: Request, response: Response, db: Session=Depends(get_db), settings: Settings=Depends(get_settings)):
    try:
        with db.begin():
            _get_session(db, request)
            token = issue_session_csrf(response, request.cookies.get(SESSION_COOKIE), settings=settings)
        return {'csrf_token':token}
    except (SQLAlchemyError, LockoutStateError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None


@router.post('/session/activity', response_model=SessionResponse, responses=ERRORS,
             dependencies=[Depends(require_session_csrf)], description=SESSION_DESCRIPTION+' Call only for intentional user activity, not polling or background timers. The current policy sets the next deadline; an expired session cannot be revived.')
def activity(request: Request, db: Session=Depends(get_db), settings: Settings=Depends(get_settings)):
    try:
        with db.begin():
            timers = read_security_policy(db, settings).timers
            return _session_body(db, _get_session(db, request, touch=True, timers=timers))
    except (SQLAlchemyError, LockoutStateError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None


@router.post('/logout', response_model=MessageResponse, responses=ERRORS,
             dependencies=[Depends(require_session_csrf)], description=SESSION_DESCRIPTION+' Revoke server session and clear cookies; repeat logout may require obtaining a new session.')
def logout(request: Request, response: Response, db: Session=Depends(get_db), settings: Settings=Depends(get_settings)):
    try:
        with db.begin():
            revoke_session(db, request.cookies.get(SESSION_COOKIE))
        clear_session_cookies(response, settings=settings)
        return {'message':'Signed out.'}
    except (SQLAlchemyError, LockoutStateError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None
