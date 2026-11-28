"""Password recovery: question proof -> purpose-bound OTP -> single-use grant."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import secrets
from uuid import UUID
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import select, func, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from app.anti_bot import verify_captcha
from app.config import Settings
from app.login_api import _meta, _block, _otp_error, _alert_after_commit
from app.login_ip_block import effective_ip_failure_threshold, IpPolicyError, record_ip_login_failure
from app.login_lockout import lock_and_check_account, record_account_failure, reset_after_completed_login, LockoutStateError
from app.login_security import LoginRequest, CredentialCheck, _DUMMY_HASH
from app.models import (User, ActivityLog, AuthenticationAnswer, RecoveryRequest, OtpChallenge,
                        PasswordResetGrant, PasswordHistory, SecuritySession)
from app.otp_security import issue_otp, verify_otp, OtpIssueError, OtpVerificationStatus
from app.otp_mailer import send_otp_email, OtpMailError
from app.password_security import verify_security_answer, verify_password, hash_password
from app.registration_api import get_db, get_settings, require_csrf, _secret
from app.registration_validation import AUTH_QUESTIONS, SelectedQuestion, RegistrationCore
from app.security_policy import read_security_policy, SecurityPolicyUnavailable
from app.security_alerts import deliver_password_changed
from app.database import get_engine
from app.safe_logging import logger
from app.registration_responses import RegistrationCreatedResponse, MessageResponse
from app.login_api import ERRORS as API_ERRORS

class QuestionOption(BaseModel):
    question_number: int
    question: str

class RecoveryStarted(BaseModel):
    recovery_id: UUID
    expires_at: datetime
    questions: list[QuestionOption]

class GrantVerified(BaseModel):
    message: str
    expires_at: datetime

class GrantStatus(BaseModel):
    authorized: bool
    expires_at: datetime

router = APIRouter(prefix='/api/auth', tags=['password recovery'])
COOKIE = 'vernal_reset'
GRANT_LIFETIME = 300
FAIL = 'Unable to verify recovery details.'
OTP_FAIL = 'Invalid, expired, or already used verification code.'

class Payload(BaseModel):
    model_config = ConfigDict(extra='forbid', hide_input_in_errors=True)

class Start(Payload):
    username: str = Field(max_length=255, repr=False)
    captcha_token: str | None = Field(default=None, max_length=8192, repr=False)
    @field_validator('username')
    @classmethod
    def safe_username(cls, v):
        return LoginRequest(username=v, password='').username

class Question(Payload):
    recovery_id: UUID
    question_number: int = Field(ge=1, le=8, strict=True)
    answer: str = Field(max_length=50, repr=False)
    answer_confirmation: str = Field(max_length=50, repr=False)
    @model_validator(mode='after')
    def validate_answer(self):
        SelectedQuestion(question_number=self.question_number, answer=self.answer)
        if self.answer != self.answer_confirmation:
            raise ValueError('Answers do not match.')
        return self

class OTP(Payload):
    challenge_id: UUID
    otp: str = Field(max_length=32, repr=False)

class Resend(Payload):
    challenge_id: UUID
    captcha_token: str | None = Field(default=None, max_length=8192, repr=False)

class NewPassword(Payload):
    password: str = Field(max_length=64, repr=False)
    password_confirmation: str = Field(max_length=64, repr=False)
    @field_validator('password')
    @classmethod
    def strength(cls, v):
        return RegistrationCore.strong_enough(v)
    @model_validator(mode='after')
    def match(self):
        if self.password != self.password_confirmation:
            raise ValueError('Mismatch Password.')
        return self


def now(): return datetime.now(timezone.utc)
def aware(v): return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
def unavailable():
    logger.warning('RECOVERY_SERVICE_UNAVAILABLE')
    return HTTPException(503, 'Recovery is temporarily unavailable. Please try again.')
def audit(db, event, meta, uid=None, **details):
    db.add(ActivityLog(event_type=event, user_id=uid, ip_address=meta['client_ip'], user_agent=meta['user_agent'], details=details))
def lock_user(db, uid):
    state = lock_and_check_account(db, uid)
    user = db.scalar(select(User).where(User.id==uid).with_for_update().execution_options(populate_existing=True))
    return state, user

def fake_questions(username, settings):
    key = bytes.fromhex(_secret(settings))
    return sorted(range(1,9), key=lambda n: hmac.digest(key, f'recovery-decoy:{username.lower()}:{n}'.encode(), 'sha256'))[:3]

def issue(db, uid, settings, meta, timers, resend=False):
    r=issue_otp(db, user_id=uid, purpose='password_reset', secret_hex=_secret(settings),
        deliver=lambda *a: send_otp_email(*a, settings=settings), manage_transaction=False,
        require_resend=resend, ip_address=meta['client_ip'], user_agent=meta['user_agent'], timers=timers)
    return {'message':'Verification code sent.', 'challenge_id':r.challenge_id, 'expires_at':r.expires_at,'next_resend_at':r.next_resend_at}

ERRORS=(SQLAlchemyError, OtpMailError, IpPolicyError, LockoutStateError, SecurityPolicyUnavailable, ValueError)

def start_impl(data, db, settings, meta, captcha_ok):
    with db.begin():
        _block(db, meta['client_ip'])
        if not captcha_ok:
            audit(db, 'CAPTCHA_FAILED', meta, flow='password_reset')
        else:
            uid=db.scalar(select(User.id).where(func.lower(User.username)==data.username.lower(), User.verified_at.is_not(None)))
            questions=db.scalars(select(AuthenticationAnswer.question_number).where(AuthenticationAnswer.user_id==uid)).all() if uid else []
            if len(questions)!=3: questions=fake_questions(data.username,settings)
            req=RecoveryRequest(user_id=uid,username_typed=data.username,expires_at=now()+timedelta(minutes=5))
            db.add(req); db.flush()
            audit(db,'RESET_REQUESTED',meta,uid)
            return {'recovery_id':req.id,'expires_at':req.expires_at,'questions':[{'question_number':n,'question':AUTH_QUESTIONS[n]} for n in sorted(questions)]}
    raise HTTPException(400,'CAPTCHA verification failed. Please try again.')

@router.post('/forgot-password', dependencies=[Depends(require_csrf)],response_model=RecoveryStarted,responses=API_ERRORS,description='Fresh CAPTCHA action password_reset. Returns three questions for either a real or simulated account. One-use five-minute recovery ID.')
async def start(data:Start, request:Request, db:Session=Depends(get_db), settings:Settings=Depends(get_settings)):
    try:
        ok=await verify_captcha(data.captcha_token,expected_action='password_reset',settings=settings)
        return await run_in_threadpool(start_impl,data,db,settings,_meta(request),ok)
    except ERRORS: raise unavailable() from None

@router.post('/recovery/answer', dependencies=[Depends(require_csrf)], response_model=RegistrationCreatedResponse,responses=API_ERRORS,description='Answer one registered question; recovery ID is single-use. Wrong answers share account and IP lockouts. Correct answer sends reset OTP.')
def answer(data:Question,request:Request,tasks:BackgroundTasks,db:Session=Depends(get_db),settings:Settings=Depends(get_settings)):
    alert=None; result=None; blocked=None
    try:
        meta=_meta(request)
        with db.begin():
            policy = read_security_policy(db, settings)
            timers = policy.timers
            _block(db,meta['client_ip'])
            initial=db.get(RecoveryRequest,data.recovery_id)
            uid=initial.user_id if initial else None
            state,user=lock_user(db,uid) if uid else (None,None)
            row=db.scalar(select(RecoveryRequest).where(RecoveryRequest.id==data.recovery_id).with_for_update().execution_options(populate_existing=True))
            valid=bool(row and row.consumed_at is None and aware(row.expires_at)>now())
            if valid:
                row.consumed_at=now()
                digest=db.scalar(select(AuthenticationAnswer.answer_hash).where(AuthenticationAnswer.user_id==uid,AuthenticationAnswer.question_number==data.question_number)) if uid else None
                correct=verify_security_answer(digest or _DUMMY_HASH,data.answer)
                if correct and digest and user and user.verified_at and not state.locked:
                    try: result=issue(db,uid,settings,meta,timers)
                    except OtpIssueError as exc: blocked=_otp_error(exc)
                else:
                    if not correct or not digest:
                        ipstatus=record_ip_login_failure(db,LoginRequest(username=row.username_typed,password=''),result=CredentialCheck(uid,False),timers=timers, failure_threshold=effective_ip_failure_threshold(settings, policy),fresh_cycle=policy.fresh_attempt_cycle,flow='password_reset',**meta)
                        if uid and not state.locked:
                            status=record_account_failure(db,uid,ip_address=meta['client_ip'],user_agent=meta['user_agent'],timers=timers,fresh_cycle=policy.fresh_attempt_cycle)
                            alert=status.alert if status else None
                        if ipstatus.blocked: blocked=HTTPException(429,'Too many attempts. Please try again later.',headers={'Retry-After':str(ipstatus.retry_after_seconds)})
                    else:
                        audit(db,'RESET_REJECTED',meta,uid)
        if alert: tasks.add_task(_alert_after_commit,alert,settings)
        if blocked: return JSONResponse(status_code=blocked.status_code,content={'detail':blocked.detail},headers=blocked.headers,background=tasks)
        if result: return result
        return JSONResponse(status_code=401,content={'detail':FAIL},background=tasks)
    except ERRORS: raise unavailable() from None


def lock_challenge(db,cid,meta):
    _block(db,meta['client_ip'])
    uid=db.scalar(select(OtpChallenge.user_id).where(OtpChallenge.id==cid,OtpChallenge.purpose=='password_reset'))
    if uid is None: return None,None,None
    state,user=lock_user(db,uid)
    return uid,state,user

def resend_impl(data,db,settings,meta,ok):
    with db.begin():
        timers=read_security_policy(db,settings).timers
        _block(db,meta['client_ip'])
        if not ok:
            audit(db,'CAPTCHA_FAILED',meta,flow='password_reset_resend')
        else:
            uid,state,user=lock_challenge(db,data.challenge_id,meta)
            row=db.get(OtpChallenge,data.challenge_id,populate_existing=True) if uid else None
            if not row or row.consumed_at or row.superseded_at or aware(row.expires_at)<=now() or state.locked or not user.verified_at:
                raise HTTPException(400,OTP_FAIL)
            return issue(db,uid,settings,meta,timers,True)
    raise HTTPException(400,'CAPTCHA verification failed. Please try again.')

@router.post('/recovery/resend', dependencies=[Depends(require_csrf)], response_model=RegistrationCreatedResponse,responses=API_ERRORS,description='Fresh CAPTCHA action password_reset_resend. Returns replacement challenge and deadlines.')
async def resend(data:Resend,request:Request,db:Session=Depends(get_db),settings:Settings=Depends(get_settings)):
    try:
        ok=await verify_captcha(data.captcha_token,expected_action='password_reset_resend',settings=settings)
        return await run_in_threadpool(resend_impl,data,db,settings,_meta(request),ok)
    except OtpIssueError as exc: raise _otp_error(exc) from None
    except ERRORS: raise unavailable() from None

@router.post('/recovery/verify', dependencies=[Depends(require_csrf)],response_model=GrantVerified,responses=API_ERRORS,description='Consumes password-reset OTP and sets a five-minute HttpOnly vernal_reset grant cookie; no login session.')
def verify(data:OTP,request:Request,response:Response,db:Session=Depends(get_db),settings:Settings=Depends(get_settings)):
    token=None
    try:
        meta=_meta(request)
        with db.begin():
            uid,state,user=lock_challenge(db,data.challenge_id,meta)
            if uid and (state.locked or not user.verified_at): raise HTTPException(400,OTP_FAIL)
            status=verify_otp(db,user_id=uid,purpose='password_reset',challenge_id=data.challenge_id,code=data.otp,secret_hex=_secret(settings),manage_transaction=False,ip_address=meta['client_ip'],user_agent=meta['user_agent'])
            if status==OtpVerificationStatus.VERIFIED and uid:
                at=now(); expiry=at+timedelta(seconds=GRANT_LIFETIME)
                db.execute(update(PasswordResetGrant).where(PasswordResetGrant.user_id==uid,PasswordResetGrant.consumed_at.is_(None)).values(consumed_at=at))
                token=secrets.token_urlsafe(32)
                db.add(PasswordResetGrant(user_id=uid,token_digest=sha256(token.encode()).hexdigest(),expires_at=expiry,created_at=at))
        if not token: raise HTTPException(400,OTP_FAIL)
        response.set_cookie(COOKIE,token,httponly=True,secure=settings.app_env.lower()!='development',samesite='lax',path='/api/auth',max_age=GRANT_LIFETIME)
        return {'message':'Verification successful.','expires_at':expiry}
    except ERRORS: raise unavailable() from None


def get_grant(db,request,meta=None):
    token=request.cookies.get(COOKIE,'')
    if not 40<=len(token)<=64: raise HTTPException(401,'Password reset authorization required.')
    digest=sha256(token.encode()).hexdigest()
    uid=db.scalar(select(PasswordResetGrant.user_id).where(PasswordResetGrant.token_digest==digest))
    if not uid: raise HTTPException(401,'Password reset authorization required.')
    if meta: _block(db,meta['client_ip'])
    state,user=lock_user(db,uid)
    grant=db.scalar(select(PasswordResetGrant).where(PasswordResetGrant.token_digest==digest).with_for_update().execution_options(populate_existing=True))
    if not grant or grant.consumed_at or aware(grant.expires_at)<=now() or state.locked or not user.verified_at:
        raise HTTPException(401,'Password reset authorization required.')
    return grant,user

@router.get('/recovery/status',response_model=GrantStatus,responses=API_ERRORS,description='Gate the Change Password page using the reset grant cookie. No grant or expired/used grant returns 401.')
def status(request:Request,db:Session=Depends(get_db)):
    try:
        with db.begin():
            grant,_=get_grant(db,request)
            return {'authorized':True,'expires_at':aware(grant.expires_at)}
    except ERRORS: raise unavailable() from None

@router.post('/recovery/change-password',dependencies=[Depends(require_csrf)],response_model=MessageResponse,responses=API_ERRORS,description='Requires reset grant cookie and pre-login CSRF. Enforces password history, revokes all existing sessions, consumes grant, sends notification.')
def change(data:NewPassword,request:Request,response:Response,tasks:BackgroundTasks,db:Session=Depends(get_db),settings:Settings=Depends(get_settings)):
    try:
        meta=_meta(request)
        with db.begin():
            grant,user=get_grant(db,request,meta); at=now()
            recent=db.scalars(select(PasswordHistory).where(PasswordHistory.user_id==user.id).order_by(PasswordHistory.changed_at.desc(),PasswordHistory.id.desc()).limit(3)).all()
            if any(verify_password(h,data.password) for h in {user.password_hash,*[x.password_hash for x in recent]}):
                raise HTTPException(400,'You cannot reuse a recent password.')
            user.password_hash=hash_password(data.password)
            db.add(PasswordHistory(user_id=user.id,password_hash=user.password_hash,changed_at=at)); db.flush()
            old=db.scalars(select(PasswordHistory).where(PasswordHistory.user_id==user.id).order_by(PasswordHistory.changed_at.desc(),PasswordHistory.id.desc()).offset(3)).all()
            for item in old: db.delete(item)
            for cls,col in ((PasswordResetGrant,'consumed_at'),(RecoveryRequest,'consumed_at'),(SecuritySession,'revoked_at'),(OtpChallenge,'superseded_at')):
                stmt=update(cls).where(cls.user_id==user.id,getattr(cls,col).is_(None))
                if cls is OtpChallenge: stmt=stmt.where(OtpChallenge.consumed_at.is_(None))
                db.execute(stmt.values({col:at}))
            reset_after_completed_login(db,user.id,now=at)
            audit(db,'PASSWORD_CHANGED',meta,user.id)
            uid,email=user.id,user.email
        response.delete_cookie(COOKIE,path='/api/auth',httponly=True,secure=settings.app_env.lower()!='development',samesite='lax')
        tasks.add_task(deliver_password_changed,uid,email,at,meta,settings=settings,session_factory=lambda:Session(get_engine()))
        return {'message':'Successfully Change Password.'}
    except ERRORS: raise unavailable() from None
