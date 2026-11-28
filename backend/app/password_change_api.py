"""Signed-in password change: password proof -> session-bound OTP -> atomic update."""
from uuid import UUID
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from app.config import Settings
from app.database import get_engine
from app.login_api import (ERRORS as API_ERRORS, _block, _get_session, _meta,
                           _otp_error, _alert_after_commit, require_session_csrf)
from app.login_ip_block import effective_ip_failure_threshold, record_ip_login_failure
from app.login_lockout import lock_and_check_account, record_account_failure, reset_after_completed_login
from app.login_security import LoginRequest, CredentialCheck
from app.models import User, OtpChallenge, PasswordHistory, PasswordResetGrant, RecoveryRequest, SecuritySession
from app.otp_mailer import send_otp_email
from app.otp_security import issue_otp, verify_otp, OtpIssueError, OtpVerificationStatus
from app.password_security import verify_password, hash_password
from app.recovery_api import Payload, NewPassword, ERRORS, audit, aware, now, COOKIE
from app.registration_api import get_db, get_settings, _secret
from app.registration_responses import RegistrationCreatedResponse, MessageResponse
from app.security_alerts import deliver_password_changed
from app.security_policy import read_security_policy
from app.session_security import SESSION_COOKIE, _digest, clear_session_cookies
from app.safe_logging import logger

router = APIRouter(prefix='/api/auth/password-change', tags=['signed-in password change'],
                   dependencies=[Depends(require_session_csrf)])
PURPOSE = 'password_change'
OTP_FAIL = 'Invalid, expired, or already used verification code.'

class Start(Payload):
    current_password: str = Field(min_length=1, max_length=64, repr=False)

class Resend(Payload):
    challenge_id: UUID

class Complete(NewPassword):
    challenge_id: UUID
    otp: str = Field(max_length=32, repr=False)


def unavailable():
    logger.warning('PASSWORD_CHANGE_UNAVAILABLE')
    return HTTPException(503, 'Password change is temporarily unavailable. Please try again.')


def identity(db, request, meta):
    # Match recovery/login lock ordering: IP -> account state -> user -> session/OTP.
    _block(db, meta['client_ip'])
    digest = _digest(request.cookies.get(SESSION_COOKIE))
    uid = db.scalar(select(SecuritySession.user_id).where(SecuritySession.token_digest == digest)) if digest else None
    if uid is None:
        raise HTTPException(401, 'An active session is required.')
    state = lock_and_check_account(db, uid)
    info = _get_session(db, request)
    user = db.get(User, info.user_id)
    return state, info, user


def send(db, info, settings, meta, timers, resend=False):
    result = issue_otp(db, user_id=info.user_id, purpose=PURPOSE,
        secret_hex=_secret(settings), deliver=lambda *a: send_otp_email(*a, settings=settings),
        manage_transaction=False, require_resend=resend, bound_session_id=info.session_id,
        ip_address=meta['client_ip'], user_agent=meta['user_agent'], timers=timers)
    return {'message':'Verification code sent.', 'challenge_id':result.challenge_id,
            'expires_at':result.expires_at, 'next_resend_at':result.next_resend_at}


@router.post('/start', response_model=RegistrationCreatedResponse, responses=API_ERRORS)
def start(data:Start, request:Request, tasks:BackgroundTasks, db:Session=Depends(get_db), settings:Settings=Depends(get_settings)):
    failure = None; alert = None; result = None
    try:
        meta = _meta(request)
        with db.begin():
            policy = read_security_policy(db, settings)
            timers = policy.timers
            state, info, user = identity(db, request, meta)
            correct = verify_password(user.password_hash, data.current_password)
            if not correct or state.locked:
                failure = HTTPException(400, 'Current password could not be verified. Please try again later.')
                if not correct:
                    ip = record_ip_login_failure(db, LoginRequest(username=user.username, password=''),
                        result=CredentialCheck(user.id, False), timers=timers, failure_threshold=effective_ip_failure_threshold(settings, policy), fresh_cycle=policy.fresh_attempt_cycle, flow=PURPOSE, **meta)
                    if not state.locked:
                        status = record_account_failure(db, user.id, ip_address=meta['client_ip'], user_agent=meta['user_agent'], timers=timers, fresh_cycle=policy.fresh_attempt_cycle)
                        alert = status.alert if status else None
                    if ip.blocked:
                        failure = HTTPException(429, 'Too many attempts. Please try again later.', headers={'Retry-After':str(ip.retry_after_seconds)})
            else:
                result = send(db, info, settings, meta, timers)
        if alert: tasks.add_task(_alert_after_commit, alert, settings)
        if failure:
            return JSONResponse(status_code=failure.status_code, content={'detail':failure.detail}, headers=failure.headers, background=tasks)
        return result
    except OtpIssueError as exc: raise _otp_error(exc) from None
    except ERRORS: raise unavailable() from None


def challenge(db, cid, info):
    return db.scalar(select(OtpChallenge).where(OtpChallenge.id==cid, OtpChallenge.user_id==info.user_id,
        OtpChallenge.purpose==PURPOSE, OtpChallenge.bound_session_id==info.session_id)
        .with_for_update().execution_options(populate_existing=True))


@router.post('/resend', response_model=RegistrationCreatedResponse, responses=API_ERRORS)
def resend(data:Resend, request:Request, db:Session=Depends(get_db), settings:Settings=Depends(get_settings)):
    try:
        meta = _meta(request)
        with db.begin():
            timers = read_security_policy(db, settings).timers
            state, info, user = identity(db, request, meta)
            row = challenge(db, data.challenge_id, info)
            if state.locked or not row or row.consumed_at or row.superseded_at or aware(row.expires_at)<=now():
                raise HTTPException(400, OTP_FAIL)
            return send(db, info, settings, meta, timers, True)
    except OtpIssueError as exc: raise _otp_error(exc) from None
    except ERRORS: raise unavailable() from None


@router.post('/complete', response_model=MessageResponse, responses=API_ERRORS)
def complete(data:Complete, request:Request, response:Response, tasks:BackgroundTasks, db:Session=Depends(get_db), settings:Settings=Depends(get_settings)):
    changed = False; failure = OTP_FAIL
    try:
        meta = _meta(request)
        with db.begin():
            state, info, user = identity(db, request, meta)
            row = challenge(db, data.challenge_id, info)
            if state.locked or not row: raise HTTPException(400, OTP_FAIL)
            status = verify_otp(db, user_id=user.id, purpose=PURPOSE, challenge_id=data.challenge_id,
                code=data.otp, secret_hex=_secret(settings), manage_transaction=False,
                bound_session_id=info.session_id, ip_address=meta['client_ip'], user_agent=meta['user_agent'])
            # Commit invalid attempts, including the third attempt. Successful OTP is single-use
            # even if the proposed password is rejected by history; a new proof is then needed.
            if status == OtpVerificationStatus.VERIFIED:
                recent = db.scalars(select(PasswordHistory).where(PasswordHistory.user_id==user.id)
                    .order_by(PasswordHistory.changed_at.desc(),PasswordHistory.id.desc()).limit(3)).all()
                if any(verify_password(h,data.password) for h in {user.password_hash,*[x.password_hash for x in recent]}):
                    failure = 'You cannot reuse a recent password. Request a new code to try again.'
                    audit(db,'PASSWORD_CHANGE_REJECTED',meta,user.id,reason='password_history')
                else:
                    at = now(); uid,email = user.id,user.email
                    user.password_hash = hash_password(data.password)
                    db.add(PasswordHistory(user_id=uid,password_hash=user.password_hash,changed_at=at)); db.flush()
                    for old in db.scalars(select(PasswordHistory).where(PasswordHistory.user_id==uid)
                        .order_by(PasswordHistory.changed_at.desc(),PasswordHistory.id.desc()).offset(3)).all(): db.delete(old)
                    for cls,col in ((PasswordResetGrant,'consumed_at'),(RecoveryRequest,'consumed_at'),(SecuritySession,'revoked_at'),(OtpChallenge,'superseded_at')):
                        stmt = update(cls).where(cls.user_id==uid,getattr(cls,col).is_(None))
                        if cls is OtpChallenge: stmt = stmt.where(OtpChallenge.consumed_at.is_(None))
                        db.execute(stmt.values({col:at}))
                    reset_after_completed_login(db,uid,now=at)
                    audit(db,'PASSWORD_CHANGED',meta,uid,flow=PURPOSE)
                    changed = True
        if not changed: raise HTTPException(400, failure)
        clear_session_cookies(response,settings=settings)
        response.delete_cookie(COOKIE,path='/api/auth',httponly=True,secure=settings.app_env.lower()!='development',samesite='lax')
        tasks.add_task(deliver_password_changed,uid,email,at,meta,settings=settings,session_factory=lambda:Session(get_engine()))
        return {'message':'Successfully Change Password.'}
    except ERRORS: raise unavailable() from None
