"""HTTP integration tests with disposable SQLite and simulated providers."""
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

import app.login_api as api
from app.main import app
from app.models import AccountSecurityState, ActivityLog, IpBlock, OtpChallenge, SecuritySession, User
from app.otp_mailer import OtpMailError
from test_registration_api import context, csrf_headers
from test_login_security import login_context, attempt

IP='192.0.2.30'

@pytest.fixture
def live(login_context):
    _, engine, uid, monkeypatch = login_context
    IpBlock.__table__.create(engine)
    SecuritySession.__table__.create(engine)
    with Session(engine) as db,db.begin():
        db.add(AccountSecurityState(user_id=uid))
    delivered, alerts = [], []
    async def captcha(data, **kwargs):
        return data.captcha_token=='fake-token'
    async def resend_captcha(token, **kwargs):
        return token=='fake-resend'
    monkeypatch.setattr(api,'verify_login_captcha',captcha)
    monkeypatch.setattr(api,'verify_login_resend_captcha',resend_captcha)
    monkeypatch.setattr(api,'send_otp_email',lambda *args,**kw: delivered.append(args))
    monkeypatch.setattr(api,'_alert_after_commit',lambda alert,settings: alerts.append(alert))
    with TestClient(app, client=(IP,50000)) as client:
        yield client,engine,uid,delivered,alerts,monkeypatch


def login(client, **changes):
    return client.post('/api/auth/login',json=attempt(**changes).model_dump(),headers=csrf_headers(client))


def verify(client, cid, code):
    return client.post('/api/auth/verify-login',json={'challenge_id':cid,'otp':code},headers=csrf_headers(client))


def auth_headers(client):
    r=client.get('/api/auth/session-csrf')
    assert r.status_code==200, r.text
    return {'X-CSRF-Token':r.json()['csrf_token']}


def start(live):
    c,_,_,mail,_,_=live
    r=login(c)
    assert r.status_code==200,r.text
    return r.json()['challenge_id'],mail[-1][2]


def finish(live):
    cid,code=start(live)
    r=verify(live[0],cid,code)
    assert r.status_code==200,r.text
    return r


def test_password_then_otp_then_session(live):
    c,e,u,mail,_,_=live
    assert c.get('/api/auth/me').status_code==401
    cid,code=start(live)
    assert 'vernal_session' not in c.cookies
    assert c.get('/api/auth/me').status_code==401
    assert mail[-1][1]=='login'
    r=verify(c,cid,code)
    assert r.status_code==200,r.text
    assert r.json()['username']=='testuser' and r.json()['role']=='user'
    assert 'token' not in r.json() and c.cookies['vernal_session'] not in r.text
    assert 'HttpOnly' in r.headers['set-cookie'] and 'SameSite=lax' in r.headers['set-cookie']
    assert c.get('/api/auth/me').json()['username']=='testuser'
    assert verify(c,cid,code).status_code==400
    with Session(e) as db:
        assert len(db.scalars(select(SecuritySession)).all())==1
        assert db.get(OtpChallenge,UUID(cid)).consumed_at is not None


@pytest.mark.parametrize('token',[None,'bad-token'])
def test_bad_captcha(live,token):
    c,e,_,mail,_,_=live
    r=login(c,captcha_token=token)
    assert r.status_code==400 and not mail
    with Session(e) as db:
        assert db.scalar(select(ActivityLog.event_type))=='CAPTCHA_FAILED'


def test_same_generic_error_and_lockout_alert(live):
    c,e,u,mail,alerts,_=live
    a=login(c,username='unknownuser',password='WrongPassword123!')
    for i in range(3):
        b=login(c,password='WrongPassword123!')
        assert a.status_code==b.status_code==401 and a.json()==b.json()
    assert len(alerts)==1 and alerts[0].tier==1 and not mail
    assert login(c).status_code==401
    assert login(c,password='WrongPassword123!').status_code==401
    with Session(e) as db:
        assert db.get(AccountSecurityState,u).consecutive_failures==3
        assert len(db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOGIN_FAILED')).all())==5


def test_unverified_and_unknown_generic(live):
    c,e,u,mail,_,_=live
    with Session(e) as db,db.begin():
        db.get(User,u).verified_at=None
    a=login(c)
    b=login(c,username='unknownuser')
    assert a.status_code==b.status_code==401 and a.json()==b.json() and not mail


def test_ip_block_and_spoofed_header_ignored(live):
    c,e,_,mail,_,_=live
    for n in range(10):
        r=c.post('/api/auth/login',json=attempt(username='unknownuser',password='WrongPassword123!').model_dump(),
                 headers={**csrf_headers(c),'X-Forwarded-For':f'192.0.2.{n+50}'})
        assert r.status_code==(429 if n==9 else 401),r.text
    assert r.headers['retry-after']=='600'
    assert login(c).status_code==429 and not mail
    with Session(e) as db:
        assert db.scalar(select(IpBlock.ip_address))==IP


def test_otp_wrong_attempts_persist(live):
    c,e,_,_,_,_=live
    cid,code=start(live)
    wrong='999999' if code!='999999' else '888888'
    for _ in range(3):
        assert verify(c,cid,wrong).status_code==400
    assert verify(c,cid,code).status_code==400
    assert c.get('/api/auth/me').status_code==401
    with Session(e) as db:
        assert db.get(OtpChallenge,UUID(cid)).failed_attempts==3
        assert not db.scalars(select(SecuritySession)).all()


def test_resend_replaces_challenge(live):
    c,e,_,mail,_,_=live
    cid,code=start(live)
    body={'challenge_id':cid,'captcha_token':'fake-resend'}
    r=c.post('/api/auth/resend-login-otp',json=body,headers=csrf_headers(c))
    assert r.status_code==429 and 'retry-after' in r.headers
    with Session(e) as db,db.begin():
        old=db.get(OtpChallenge,UUID(cid)); old.created_at=datetime.now(timezone.utc)-timedelta(seconds=61)
    assert c.post('/api/auth/resend-login-otp',json={**body,'captcha_token':'wrong'},headers=csrf_headers(c)).status_code==400
    r=c.post('/api/auth/resend-login-otp',json=body,headers=csrf_headers(c))
    assert r.status_code==200,r.text
    new=r.json()['challenge_id']; assert new!=cid
    assert verify(c,cid,code).status_code==400
    assert verify(c,new,mail[-1][2]).status_code==200


def test_session_csrf_activity_and_logout(live):
    c,e,_,_,_,_=live
    finish(live)
    old=c.cookies['vernal_session']
    assert c.post('/api/auth/session/activity',headers=csrf_headers(c)).status_code==403
    assert c.post('/api/auth/logout').status_code==403
    h=auth_headers(c)
    before=c.get('/api/auth/me').json()['idle_expires_at']
    assert c.get('/api/auth/me').json()['idle_expires_at']==before
    assert c.post('/api/auth/session/activity',headers=h).status_code==200
    assert c.post('/api/auth/logout',headers=h).status_code==200
    assert 'vernal_session' not in c.cookies and c.get('/api/auth/me').status_code==401
    c.cookies.set('vernal_session',old,path='/api')
    assert c.get('/api/auth/me').status_code==401


def test_expired_session_cannot_be_revived(live):
    c,e,_,_,_,_=live
    finish(live); h=auth_headers(c)
    with Session(e) as db,db.begin():
        db.scalar(select(SecuritySession)).idle_expires_at=datetime.now(timezone.utc)-timedelta(seconds=1)
    assert c.get('/api/auth/me').status_code==401
    assert c.post('/api/auth/session/activity',headers=h).status_code==401


def test_admin_session_survives_ban_but_new_login_blocked(live):
    c,e,u,_,_,_=live
    with Session(e) as db,db.begin():
        db.get(User,u).role='admin'
    assert finish(live).json()['role']=='admin'
    with Session(e) as db,db.begin():
        now=datetime.now(timezone.utc)
        db.add(IpBlock(ip_address=IP,blocked_until=now+timedelta(minutes=10),failure_count=10,window_started_at=now-timedelta(minutes=2),created_at=now))
    assert c.get('/api/auth/me').json()['role']=='admin'
    assert login(c).status_code==429
    assert c.post('/api/auth/logout',headers=auth_headers(c)).status_code==200


def test_smtp_failure_rolls_back(live):
    c,e,_,_,_,mp=live
    def fail(*args,**kw): raise OtpMailError('private details')
    mp.setattr(api,'send_otp_email',fail)
    r=login(c); assert r.status_code==503 and 'private details' not in r.text
    with Session(e) as db:
        assert not db.scalars(select(OtpChallenge)).all()
        assert not db.scalars(select(SecuritySession)).all()


def test_openapi_response_models(live):
    paths=live[0].get('/openapi.json').json()['paths']
    for path,method in [('login','post'),('verify-login','post'),('resend-login-otp','post'),('me','get'),('session-csrf','get'),('session/activity','post'),('logout','post')]:
        schema=paths['/api/auth/'+path][method]['responses']['200']['content']['application/json']['schema']
        assert '$ref' in schema


def test_email_login_uses_same_account_and_otp(live):
    c, e, u, mail, _, _ = live
    wrong = login(c, username='TEST@EXAMPLE.COM', password='WrongPassword123!')
    unknown = login(c, username='missing@example.com', password='WrongPassword123!')
    assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()
    with Session(e) as db:
        assert db.get(AccountSecurityState, u).consecutive_failures == 1
    r = login(c, username='TEST@EXAMPLE.COM')
    assert r.status_code == 200, r.text
    assert 'vernal_session' not in c.cookies
    r = verify(c, r.json()['challenge_id'], mail[-1][2])
    assert r.status_code == 200 and r.json()['username'] == 'testuser'
