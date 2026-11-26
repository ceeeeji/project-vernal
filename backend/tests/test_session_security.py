"""Disposable SQLite tests. PostgreSQL locking still requires integration tests."""
import hashlib
from datetime import timedelta
from uuid import uuid4

import pytest
from fastapi import Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AccountSecurityState, ActivityLog, IpBlock, OtpChallenge, SecuritySession, User
from app.otp_security import OtpVerificationStatus
from app.session_security import (complete_login, check_session, revoke_session, set_session_cookie,
                                  clear_session_cookies, issue_session_csrf, session_csrf_is_valid,
                                  SESSION_COOKIE, SESSION_CSRF_COOKIE)
from test_login_otp import otp_db, send, AT, IP, KEY, login_context, context


def complete(otp_db, cid, code='012345', now=AT+timedelta(seconds=1), **kwargs):
    with Session(otp_db[0]) as db, db.begin():
        return complete_login(db,challenge_id=cid,code=code,secret_hex=KEY,client_ip=IP,now=now,**kwargs)


def fresh(otp_db):
    return complete(otp_db,send(otp_db).challenge_id)


def check(otp_db, token, *, now=AT+timedelta(seconds=2), touch=False):
    with Session(otp_db[0]) as db, db.begin():
        return check_session(db,token,now=now,touch=touch)


@pytest.mark.parametrize('role',['user','admin'])
def test_complete_atomic_and_digest_only(otp_db,role):
    engine,uid,_=otp_db
    with Session(engine) as db,db.begin():
        db.get(User,uid).role=role
    result=fresh(otp_db)
    assert result.status is OtpVerificationStatus.VERIFIED
    assert len(result.token)==43 and result.token not in repr(result)
    assert result.session.role==role
    assert result.session.idle_expires_at==AT+timedelta(seconds=901)
    with Session(engine) as db:
        row=db.get(SecuritySession,result.session.session_id)
        assert row.token_digest==hashlib.sha256(result.token.encode()).hexdigest()
        assert row.token_digest!=result.token and row.revoked_at is None
        assert db.get(AccountSecurityState,uid).consecutive_failures==0
        assert all(result.token not in str(log.details) for log in db.scalars(select(ActivityLog)))
        assert db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOGIN_SUCCESS')).one().user_id==uid


def test_wrong_code_then_replay(otp_db):
    cid=send(otp_db).challenge_id
    bad=complete(otp_db,cid,'999999')
    assert bad.token is None and bad.session is None
    with Session(otp_db[0]) as db:
        assert db.get(OtpChallenge,cid).failed_attempts==1
        assert not db.scalars(select(SecuritySession)).all()
        assert db.get(AccountSecurityState,otp_db[1]).consecutive_failures==2
    good=complete(otp_db,cid)
    replay=complete(otp_db,cid)
    assert good.token and replay.token is None
    with Session(otp_db[0]) as db:
        assert len(db.scalars(select(SecuritySession)).all())==1


def test_rollback_after_session_creation(otp_db):
    cid=send(otp_db).challenge_id
    with pytest.raises(RuntimeError,match='simulate'):
        with Session(otp_db[0]) as db,db.begin():
            r=complete_login(db,challenge_id=cid,code='012345',secret_hex=KEY,client_ip=IP,now=AT+timedelta(seconds=1))
            assert r.token
            raise RuntimeError('simulate failure before commit')
    with Session(otp_db[0]) as db:
        assert db.get(OtpChallenge,cid).consumed_at is None
        assert db.get(AccountSecurityState,otp_db[1]).consecutive_failures==2
        assert not db.scalars(select(SecuritySession)).all()
        assert not db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOGIN_SUCCESS')).all()
    assert complete(otp_db,cid).token


@pytest.mark.parametrize('token',[None,'','a'*42,'a'*44,'a'*42+'é','a'*43,'../token'])
def test_unknown_or_malformed_token(otp_db,token):
    assert check(otp_db,token) is None


def test_idle_boundary_and_no_resurrection(otp_db):
    r=fresh(otp_db)
    expiry=r.session.idle_expires_at
    assert check(otp_db,r.token,now=expiry-timedelta(seconds=1))
    assert check(otp_db,r.token,now=expiry,touch=True) is None
    assert check(otp_db,r.token,now=expiry+timedelta(seconds=1)) is None


def test_passive_poll_does_not_touch(otp_db):
    r=fresh(otp_db)
    for n in range(1,15):
        assert check(otp_db,r.token,now=AT+timedelta(minutes=n)).idle_expires_at==r.session.idle_expires_at
    assert check(otp_db,r.token,now=r.session.idle_expires_at) is None


def test_activity_extends_timeout(otp_db):
    r=fresh(otp_db)
    at=AT+timedelta(minutes=14)
    assert check(otp_db,r.token,now=at,touch=True).idle_expires_at==at+timedelta(minutes=15)
    assert check(otp_db,r.token,now=at+timedelta(minutes=14))
    assert check(otp_db,r.token,now=at+timedelta(minutes=15)) is None


def test_role_current_and_unverified_account_denied(otp_db):
    r=fresh(otp_db)
    with Session(otp_db[0]) as db,db.begin():
        db.get(User,otp_db[1]).role='admin'
    assert check(otp_db,r.token).role=='admin'
    with Session(otp_db[0]) as db,db.begin():
        db.get(User,otp_db[1]).verified_at=None
    assert check(otp_db,r.token) is None


@pytest.mark.parametrize('role',['user','admin'])
def test_existing_session_survives_ip_block(otp_db,role):
    r=fresh(otp_db)
    with Session(otp_db[0]) as db,db.begin():
        db.get(User,otp_db[1]).role=role
        db.add(IpBlock(ip_address=IP,blocked_until=AT+timedelta(minutes=10),failure_count=10,window_started_at=AT,created_at=AT))
    assert check(otp_db,r.token).role==role


def test_logout_revokes_and_idempotent(otp_db):
    r=fresh(otp_db)
    with Session(otp_db[0]) as db,db.begin():
        assert revoke_session(db,r.token,now=AT+timedelta(seconds=2))
    with Session(otp_db[0]) as db,db.begin():
        assert not revoke_session(db,r.token,now=AT+timedelta(seconds=3))
        assert check_session(db,r.token,now=AT+timedelta(seconds=3)) is None
    with Session(otp_db[0]) as db:
        assert len(db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOGOUT')).all())==1


def test_login_rotates_previous_token(otp_db):
    r=fresh(otp_db)
    at=AT+timedelta(minutes=1)
    cid=send(otp_db,at).challenge_id
    second=complete(otp_db,cid,'123456',at+timedelta(seconds=1),previous_token=r.token)
    assert second.token!=r.token and second.session.session_id!=r.session.session_id
    assert check(otp_db,r.token,now=at+timedelta(seconds=2)) is None
    assert check(otp_db,second.token,now=at+timedelta(seconds=2))


@pytest.mark.parametrize('env,secure',[('development',False),('production',True)])
def test_cookie_settings_and_clear(otp_db,env,secure):
    r=fresh(otp_db)
    settings=Settings(_env_file=None,app_env=env,otp_hmac_key=KEY)
    response=Response()
    set_session_cookie(response,r.token,settings=settings)
    cookie=response.headers.getlist('set-cookie')[0]
    assert f'{SESSION_COOKIE}={r.token}' in cookie
    assert 'HttpOnly' in cookie and 'SameSite=lax' in cookie and 'Path=/api' in cookie
    assert ('; Secure' in cookie)==secure and 'Domain=' not in cookie and 'Max-Age' not in cookie
    assert response.headers['cache-control']=='no-store'
    response=Response()
    clear_session_cookies(response,settings=settings)
    assert len(response.headers.getlist('set-cookie'))==2
    assert all('Max-Age=0' in c and 'Path=/api' in c for c in response.headers.getlist('set-cookie'))


def request(token,signature,csrf):
    return Request({'type':'http','headers':[(b'cookie',f'{SESSION_COOKIE}={token}; {SESSION_CSRF_COOKIE}={signature}'.encode()),(b'x-csrf-token',csrf.encode())]})


def test_session_csrf_bound_and_expiration(otp_db,monkeypatch):
    r=fresh(otp_db)
    settings=Settings(_env_file=None,otp_hmac_key=KEY)
    monkeypatch.setattr('app.session_security.time.time',lambda:100000)
    response=Response()
    csrf=issue_session_csrf(response,r.token,settings=settings)
    sig=response.headers['set-cookie'].split(';')[0].split('=',1)[1]
    assert session_csrf_is_valid(request(r.token,sig,csrf),settings=settings)
    assert not session_csrf_is_valid(request('z'*43,sig,csrf),settings=settings)
    assert not session_csrf_is_valid(request(r.token,'a'*64,csrf),settings=settings)
    assert not session_csrf_is_valid(request(r.token,sig,'bad'),settings=settings)
    monkeypatch.setattr('app.session_security.time.time',lambda:103601)
    assert not session_csrf_is_valid(request(r.token,sig,csrf),settings=settings)


def test_requires_explicit_transaction(otp_db):
    with Session(otp_db[0]) as db:
        with pytest.raises(RuntimeError,match='transaction'):
            check_session(db,None)
