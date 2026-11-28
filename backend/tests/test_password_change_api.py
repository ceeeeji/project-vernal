from datetime import datetime,timedelta,timezone
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import User,OtpChallenge,SecuritySession,ActivityLog,AccountSecurityState
from app.password_security import verify_password
import app.password_change_api as change
from test_remaining_features import final
from test_login_api import live,finish,auth_headers
from test_login_security import login_context
from test_registration_api import context,csrf_headers
import pytest
OLD='ExamplePassword123!'
NEW='AnotherPassword123!'
@pytest.fixture
def signed(final):
    c,e,u,mail,alerts,m=final
    finish(final)
    with Session(e) as db,db.begin():
        for row in db.scalars(select(OtpChallenge)): row.created_at=datetime.now(timezone.utc)-timedelta(seconds=100)
    m.setattr(change,'send_otp_email',lambda *a,**kw:mail.append(a))
    m.setattr(change,'deliver_password_changed',lambda *a,**kw:alerts.append('password_changed'))
    m.setattr(change,'_alert_after_commit',lambda a,s:alerts.append(a))
    return final

def post(c,action,body): return c.post('/api/auth/password-change/'+action,json=body,headers=auth_headers(c))
def start(c,password=OLD): return post(c,'start',{'current_password':password})
def complete(c,cid,code,password=NEW): return post(c,'complete',{'challenge_id':cid,'otp':code,'password':password,'password_confirmation':password})

def test_full_change(signed):
    c,e,u,mail,alerts,_=signed
    r=start(c); assert r.status_code==200,r.text
    cid=r.json()['challenge_id']; code=mail[-1][2]
    assert mail[-1][1]=='password_change'
    r=complete(c,cid,code); assert r.status_code==200,r.text
    assert c.get('/api/auth/me').status_code==401
    assert alerts[-1]=='password_changed'
    with Session(e) as db:
        assert verify_password(db.get(User,u).password_hash,NEW)
        assert db.get(OtpChallenge,UUID(cid)).consumed_at
        assert all(x.revoked_at for x in db.scalars(select(SecuritySession)))
        assert db.scalar(select(ActivityLog).where(ActivityLog.event_type=='PASSWORD_CHANGED'))

def test_wrong_password_and_csrf(signed):
    c,e,u,mail,_,_=signed
    assert c.post('/api/auth/password-change/start',json={'current_password':OLD}).status_code==403
    assert start(c,'WrongPassword123!').status_code==400
    assert len(mail)==1
    with Session(e) as db: assert db.get(AccountSecurityState,u).consecutive_failures==1

def test_wrong_otp_three_attempts(signed):
    c,e,u,mail,_,_=signed
    r=start(c); assert r.status_code==200,r.text
    cid=r.json()['challenge_id']; code=mail[-1][2]
    wrong='000000' if code!='000000' else '111111'
    for _ in range(3): assert complete(c,cid,wrong).status_code==400
    assert complete(c,cid,code).status_code==400
    with Session(e) as db:
        row=db.get(OtpChallenge,UUID(cid)); assert row.failed_attempts==3 and row.superseded_at
        assert verify_password(db.get(User,u).password_hash,OLD)

def test_history_and_resend(signed):
    c,e,u,mail,_,_=signed
    r=start(c); assert r.status_code==200,r.text
    cid=r.json()['challenge_id']; oldcode=mail[-1][2]
    assert post(c,'resend',{'challenge_id':cid}).status_code==429
    with Session(e) as db,db.begin(): db.get(OtpChallenge,UUID(cid)).created_at=datetime.now(timezone.utc)-timedelta(seconds=100)
    r=post(c,'resend',{'challenge_id':cid}); assert r.status_code==200,r.text
    replacement=r.json()['challenge_id']; code=mail[-1][2]
    assert complete(c,cid,oldcode).status_code==400
    r=complete(c,replacement,code,OLD); assert r.status_code==400 and 'reuse' in r.text
    assert complete(c,replacement,code).status_code==400

@pytest.mark.parametrize('role',['user','admin'])
def test_session_binding(signed,role):
    import secrets,hashlib
    from fastapi.testclient import TestClient
    from app.main import app
    c,e,u,mail,_,_=signed
    r=start(c); assert r.status_code==200,r.text
    cid=r.json()['challenge_id']; code=mail[-1][2]
    token=secrets.token_urlsafe(32); at=datetime.now(timezone.utc)
    with Session(e) as db,db.begin():
        db.get(User,u).role=role
        db.add(SecuritySession(user_id=u,token_digest=hashlib.sha256(token.encode()).hexdigest(),created_at=at,last_activity_at=at,idle_expires_at=at+timedelta(minutes=15)))
    with TestClient(app,client=('192.0.2.31',50000)) as other:
        other.cookies.set('vernal_session',token,path='/api')
        assert complete(other,cid,code).status_code==400
        assert post(other,'resend',{'challenge_id':cid}).status_code==400
    assert complete(c,cid,code).status_code==200

def test_expired_and_wrong_purpose(signed):
    c,e,u,mail,_,_=signed
    r=start(c); assert r.status_code==200,r.text
    cid=r.json()['challenge_id']; code=mail[-1][2]
    assert c.post('/api/auth/recovery/verify',json={'challenge_id':cid,'otp':code},headers=csrf_headers(c)).status_code==400
    with Session(e) as db,db.begin():
        db.get(OtpChallenge,UUID(cid)).expires_at=datetime.now(timezone.utc)-timedelta(seconds=1)
    assert complete(c,cid,code).status_code==400
    with Session(e) as db: assert verify_password(db.get(User,u).password_hash,OLD)

def test_invalid_password_and_mismatch_do_not_consume_code(signed):
    c,e,u,mail,_,_=signed
    r=start(c); assert r.status_code==200,r.text
    cid=r.json()['challenge_id']; code=mail[-1][2]
    assert complete(c,cid,code,'weak').status_code==422
    assert post(c,'complete',{'challenge_id':cid,'otp':code,'password':NEW,'password_confirmation':OLD}).status_code==422
    with Session(e) as db: assert db.get(OtpChallenge,UUID(cid)).consumed_at is None
    assert complete(c,cid,code).status_code==200

def test_revoked_session_cannot_replay(signed):
    c,e,u,mail,_,_=signed
    r=start(c); assert r.status_code==200,r.text
    cid=r.json()['challenge_id']; code=mail[-1][2]
    token=c.cookies['vernal_session']; headers=auth_headers(c); sig=c.cookies['vernal_session_csrf_sig']
    assert complete(c,cid,code).status_code==200
    c.cookies.set('vernal_session',token,path='/api'); c.cookies.set('vernal_session_csrf_sig',sig,path='/api')
    assert c.post('/api/auth/password-change/complete',json={'challenge_id':cid,'otp':code,'password':NEW,'password_confirmation':NEW},headers=headers).status_code==401
