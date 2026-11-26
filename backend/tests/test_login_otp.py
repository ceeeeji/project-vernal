"""Phase 3D regression tests, disposable SQLite and fake delivery only."""
import asyncio
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.login_otp import (issue_login_otp, resend_login_otp, verify_login_otp,
                           verify_login_resend_captcha)
from app.login_security import CredentialCheck, check_login_credentials
from app.models import AccountSecurityState, ActivityLog, IpBlock, OtpChallenge, SecuritySession, User
from app.otp_mailer import OtpMailError
from app.otp_security import OtpIssueError, OtpVerificationStatus, issue_otp
from test_login_security import context, login_context, attempt

AT = datetime(2026, 11, 26, 1, tzinfo=timezone.utc)
IP = '192.0.2.30'
KEY = 'a'*64


@pytest.fixture
def otp_db(login_context):
    _, engine, uid, monkeypatch = login_context
    IpBlock.__table__.create(engine)
    SecuritySession.__table__.create(engine)
    with Session(engine) as db, db.begin():
        db.add(AccountSecurityState(user_id=uid, consecutive_failures=2))
    codes = iter(['012345', '123456', '234567', '345678', '456789'])
    monkeypatch.setattr('app.otp_security.generate_otp', lambda: next(codes))
    return engine, uid, []


def send(otp_db, at=AT, *, credentials=None, deliver=None):
    engine, uid, delivered = otp_db
    with Session(engine) as db, db.begin():
        result = credentials if credentials is not None else check_login_credentials(db, attempt())
        return issue_login_otp(db, credentials=result, secret_hex=KEY, client_ip=IP,
                               deliver=deliver or (lambda *args: delivered.append(args)), now=at)


def resend(otp_db, cid, at=AT+timedelta(seconds=60), *, deliver=None):
    engine, uid, delivered = otp_db
    with Session(engine) as db, db.begin():
        return resend_login_otp(db, challenge_id=cid, secret_hex=KEY, client_ip=IP,
                                deliver=deliver or (lambda *args: delivered.append(args)), now=at)


def verify(otp_db, cid, code='012345', at=AT+timedelta(seconds=1)):
    with Session(otp_db[0]) as db, db.begin():
        return verify_login_otp(db, challenge_id=cid, code=code, secret_hex=KEY, client_ip=IP, now=at)


def test_issue_only_digest_and_metadata_no_session_or_counter_reset(otp_db):
    engine, uid, delivered = otp_db
    r = send(otp_db)
    assert r.expires_at == AT+timedelta(minutes=5) and r.next_resend_at == AT+timedelta(seconds=60)
    assert delivered == [('test@example.com','login','012345',r.expires_at)]
    assert not hasattr(r, 'code')
    with Session(engine) as db:
        c = db.get(OtpChallenge, r.challenge_id)
        assert c.user_id == uid and c.purpose == 'login' and len(c.code_digest) == 64
        assert c.code_digest != '012345' and c.consumed_at is None
        assert db.get(AccountSecurityState, uid).consecutive_failures == 2
        assert db.scalars(select(SecuritySession)).all() == []
        assert all('012345' not in str(x.details) for x in db.scalars(select(ActivityLog)))


@pytest.mark.parametrize('known', [True, False])
def test_rejected_credentials_cannot_issue(otp_db, known):
    with pytest.raises(OtpIssueError, match='unavailable'):
        send(otp_db, credentials=CredentialCheck(otp_db[1] if known else None, False))
    assert otp_db[2] == []


def test_unverified_account_cannot_issue_even_with_stale_accepted_result(otp_db):
    with Session(otp_db[0]) as db, db.begin():
        db.get(User, otp_db[1]).verified_at = None
    with pytest.raises(OtpIssueError, match='unavailable'):
        send(otp_db, credentials=CredentialCheck(otp_db[1], True))
    assert not otp_db[2]


@pytest.mark.parametrize('role',['user','admin'])
def test_single_use_for_both_roles_no_session_or_reset(otp_db, role):
    engine, uid, _ = otp_db
    with Session(engine) as db, db.begin():
        db.get(User, uid).role = role
    r = send(otp_db)
    ok = verify(otp_db,r.challenge_id)
    assert ok.status is OtpVerificationStatus.VERIFIED and ok.account_id == uid
    replay = verify(otp_db,r.challenge_id)
    assert replay.status is OtpVerificationStatus.UNAVAILABLE and replay.account_id is None
    with Session(engine) as db:
        assert db.get(AccountSecurityState,uid).consecutive_failures == 2
        assert not db.scalars(select(SecuritySession)).all()
        assert [x.event_type for x in db.scalars(select(ActivityLog).order_by(ActivityLog.id))] == ['OTP_SENT','OTP_VERIFIED','OTP_FAILED']


def test_three_wrong_codes_invalidate_and_log_without_raw_codes(otp_db):
    r = send(otp_db)
    for code in ['999999','wrong','888888']:
        result = verify(otp_db,r.challenge_id,code)
        assert result.status is OtpVerificationStatus.INVALID and result.account_id is None
    assert verify(otp_db,r.challenge_id).status is OtpVerificationStatus.UNAVAILABLE
    with Session(otp_db[0]) as db:
        c = db.get(OtpChallenge,r.challenge_id)
        assert c.failed_attempts == 3 and c.superseded_at is not None
        logs = db.scalars(select(ActivityLog).where(ActivityLog.event_type=='OTP_FAILED')).all()
        assert len(logs) == 4
        assert all('999999' not in str(x.details) and '888888' not in str(x.details) and 'wrong' not in str(x.details) for x in logs)


def test_expiration_at_exact_boundary(otp_db):
    r=send(otp_db)
    assert verify(otp_db,r.challenge_id,at=r.expires_at).status is OtpVerificationStatus.EXPIRED
    with pytest.raises(OtpIssueError,match='unavailable'):
        resend(otp_db,r.challenge_id,r.expires_at)


def test_resend_cooldown_rotation_and_stale_challenge_rejection(otp_db):
    first=send(otp_db)
    with pytest.raises(OtpIssueError,match='cooldown') as exc:
        resend(otp_db,first.challenge_id,AT+timedelta(seconds=59))
    assert exc.value.retry_after_seconds==1
    second=resend(otp_db,first.challenge_id)
    assert second.challenge_id != first.challenge_id and second.resends_remaining_in_window==2
    assert verify(otp_db,first.challenge_id,at=AT+timedelta(seconds=61)).status is OtpVerificationStatus.UNAVAILABLE
    with pytest.raises(OtpIssueError,match='unavailable'):
        resend(otp_db,first.challenge_id,AT+timedelta(seconds=120))
    assert verify(otp_db,second.challenge_id,'123456',AT+timedelta(seconds=62)).status is OtpVerificationStatus.VERIFIED


def test_three_resends_then_rate_limit(otp_db):
    r=send(otp_db)
    for i in range(1,4):
        r=resend(otp_db,r.challenge_id,AT+timedelta(minutes=i))
    assert r.resends_remaining_in_window==0
    with pytest.raises(OtpIssueError,match='rate_limited'):
        resend(otp_db,r.challenge_id,AT+timedelta(minutes=4))
    assert len(otp_db[2])==4


def test_repeated_password_check_cannot_bypass_account_send_limits(otp_db):
    send(otp_db)
    with pytest.raises(OtpIssueError,match='cooldown'):
        send(otp_db,AT+timedelta(seconds=1))
    assert len(otp_db[2])==1


def test_other_purpose_and_unknown_challenge_not_accepted(otp_db):
    engine,uid,_=otp_db
    with Session(engine) as db,db.begin():
        reset=issue_otp(db,user_id=uid,purpose='password_reset',secret_hex=KEY,deliver=lambda *_:None,now=AT,manage_transaction=False)
    for cid in [reset.challenge_id, uuid4()]:
        assert verify(otp_db,cid).status is OtpVerificationStatus.UNAVAILABLE
        with pytest.raises(OtpIssueError,match='unavailable'):
            resend(otp_db,cid)
    with Session(engine) as db:
        assert db.get(OtpChallenge,reset.challenge_id).consumed_at is None
        assert db.get(OtpChallenge,reset.challenge_id).failed_attempts==0


@pytest.mark.parametrize('block_kind',['ip','account'])
@pytest.mark.parametrize('role',['user','admin'])
def test_block_applies_to_issue_resend_and_verify_but_not_existing_session(otp_db,block_kind,role):
    engine,uid,_=otp_db
    r=send(otp_db)
    sid=uuid4()
    with Session(engine) as db,db.begin():
        db.get(User,uid).role=role
        db.add(SecuritySession(id=sid,user_id=uid,token_digest='b'*64,created_at=AT,last_activity_at=AT,idle_expires_at=AT+timedelta(minutes=15)))
        if block_kind=='ip':
            db.add(IpBlock(ip_address=IP,blocked_until=AT+timedelta(minutes=10),failure_count=10,window_started_at=AT,created_at=AT))
        else:
            db.get(AccountSecurityState,uid).locked_until=AT+timedelta(minutes=2)
    for fn in [lambda:send(otp_db,AT+timedelta(seconds=61)),lambda:resend(otp_db,r.challenge_id),lambda:verify(otp_db,r.challenge_id)]:
        with pytest.raises(OtpIssueError,match='unavailable'):
            fn()
    with Session(engine) as db:
        assert db.get(OtpChallenge,r.challenge_id).consumed_at is None
        assert db.get(SecuritySession,sid).revoked_at is None
    assert len(otp_db[2])==1


def test_mail_failure_rolls_back_resend_keeps_old_code(otp_db):
    r=send(otp_db)
    def fail(*_): raise OtpMailError('Unable to deliver verification email')
    with pytest.raises(OtpMailError):
        resend(otp_db,r.challenge_id,deliver=fail)
    assert verify(otp_db,r.challenge_id,at=AT+timedelta(seconds=61)).status is OtpVerificationStatus.VERIFIED


def test_consumption_rollback_allows_atomic_session_creation_later(otp_db):
    r=send(otp_db)
    with pytest.raises(RuntimeError,match='simulated'):
        with Session(otp_db[0]) as db,db.begin():
            assert verify_login_otp(db,challenge_id=r.challenge_id,code='012345',secret_hex=KEY,client_ip=IP,now=AT+timedelta(seconds=1)).status is OtpVerificationStatus.VERIFIED
            raise RuntimeError('simulated session creation failure')
    assert verify(otp_db,r.challenge_id).status is OtpVerificationStatus.VERIFIED
    with Session(otp_db[0]) as db:
        assert len(db.scalars(select(ActivityLog).where(ActivityLog.event_type=='OTP_VERIFIED')).all())==1


def test_verification_requires_caller_transaction(otp_db):
    with Session(otp_db[0]) as db:
        with pytest.raises(RuntimeError,match='caller-managed'):
            verify_login_otp(db,challenge_id=uuid4(),code='012345',secret_hex=KEY,client_ip=IP)


@pytest.mark.parametrize('action,expected',[('login_resend',True),('login',False),('registration_resend',False)])
def test_resend_captcha_action(action,expected):
    cfg=Settings(_env_file=None,captcha_provider='turnstile',turnstile_secret_key='fake-key')
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _:httpx.Response(200,json={'success':True,'hostname':'localhost','action':action}))) as client:
            return await verify_login_resend_captcha('fake-token',settings=cfg,client=client)
    assert asyncio.run(run()) is expected


def test_login_otp_routes_require_csrf(login_context):
    client,*_=login_context
    for path in ('/api/auth/verify-login', '/api/auth/resend-login-otp'):
        assert path in client.get('/openapi.json').json()['paths']
        assert client.post(path, json={'challenge_id':str(uuid4())}).status_code == 403
