"""Recovery, monitoring and encrypted note integration; fake SMTP and CAPTCHA."""
from datetime import datetime,timedelta,timezone
from uuid import uuid4
import pytest
from sqlalchemy import select, text, DefaultClause
from sqlalchemy.orm import Session
from app.main import app
from app.models import (AuthenticationAnswer,RecoveryRequest,PasswordResetGrant,VaultNote,SecurityFlag,User,ActivityLog,OtpChallenge,AccountSecurityState,PasswordHistory,SecuritySession)
from app.password_security import hash_security_answer,verify_password
from app.registration_api import get_settings
from app.monitoring import run_monitor
from app.vault_api import encrypt_note,decrypt_note
from cryptography.exceptions import InvalidTag
import app.recovery_api as recovery
from test_registration_api import context,csrf_headers
from test_login_security import login_context
from test_login_api import live,finish,auth_headers,login

@pytest.fixture
def final(live):
    c,e,u,mail,alerts,m=live
    old=SecurityFlag.__table__.c.details.server_default
    SecurityFlag.__table__.c.details.server_default=DefaultClause(text("'{}'"))
    for model in (RecoveryRequest,PasswordResetGrant,VaultNote,SecurityFlag): model.__table__.create(e)
    SecurityFlag.__table__.c.details.server_default=old
    with Session(e) as db,db.begin():
        for n in (1,3,6): db.add(AuthenticationAnswer(user_id=u,question_number=n,answer_hash=hash_security_answer('Answer')))
        db.add(PasswordHistory(user_id=u,password_hash=db.get(User,u).password_hash))
    cfg=app.dependency_overrides[get_settings](); cfg.vault_encryption_key=__import__('pydantic').SecretStr('b'*64)
    async def captcha(token,**kwargs): return token=='valid'
    m.setattr(recovery,'verify_captcha',captcha)
    m.setattr(recovery,'send_otp_email',lambda *a,**kw:mail.append(a))
    m.setattr(recovery,'_alert_after_commit',lambda a,s:alerts.append(a))
    m.setattr(recovery,'deliver_password_changed',lambda *a,**kw:alerts.append('password_changed'))
    yield live

def post(c,path,data): return c.post('/api/auth/'+path,json=data,headers=csrf_headers(c))
def begin(c,name='testuser',token='valid'):
    return post(c,'forgot-password',{'username':name,'captcha_token':token})
def answer(c,rid,answer='Answer',number=1):
    return post(c,'recovery/answer',{'recovery_id':rid,'question_number':number,'answer':answer,'answer_confirmation':answer})
def otp(c,cid,code): return post(c,'recovery/verify',{'challenge_id':cid,'otp':code})
def change(c,p): return post(c,'recovery/change-password',{'password':p,'password_confirmation':p})
def start_reset(final):
    c,e,u,mail,_,_=final
    r=begin(c); assert r.status_code==200,r.text
    r=answer(c,r.json()['recovery_id']); assert r.status_code==200,r.text
    return r.json()['challenge_id'],mail[-1][2]
def grant(final):
    cid,code=start_reset(final); r=otp(final[0],cid,code); assert r.status_code==200,r.text; return cid,code

def test_recovery_full_with_session_revocation(final):
    c,e,u,mail,alerts,_=final
    finish(final)
    with Session(e) as db,db.begin():
        for row in db.scalars(select(OtpChallenge)): row.created_at=datetime.now(timezone.utc)-timedelta(seconds=100)
    assert c.get('/api/auth/recovery/status').status_code==401
    cid,code=grant(final)
    assert c.get('/api/auth/recovery/status').status_code==200
    assert c.get('/api/auth/me').status_code==200
    assert otp(c,cid,code).status_code==400
    assert change(c,'ExamplePassword123!').status_code==400
    r=change(c,'NewPassword123!'); assert r.status_code==200,r.text
    assert c.get('/api/auth/me').status_code==401
    assert c.get('/api/auth/recovery/status').status_code==401
    assert change(c,'AnotherPassword123!').status_code==401
    assert alerts[-1]=='password_changed'
    with Session(e) as db:
        assert verify_password(db.get(User,u).password_hash,'NewPassword123!')
        assert all(x.revoked_at for x in db.scalars(select(SecuritySession)))
        assert all(x.consumed_at for x in db.scalars(select(PasswordResetGrant)))
        assert db.scalar(select(ActivityLog).where(ActivityLog.event_type=='PASSWORD_CHANGED'))

def test_recovery_unknown_and_wrong_answer(final):
    c,e,u,mail,_,_=final
    a,b=begin(c),begin(c,'unknownuser'); assert a.status_code==b.status_code==200
    assert len(a.json()['questions'])==len(b.json()['questions'])==3
    x=answer(c,a.json()['recovery_id'],'Wrong')
    y=answer(c,b.json()['recovery_id'],'Wrong',b.json()['questions'][0]['question_number'])
    assert x.status_code==y.status_code==401 and x.json()==y.json() and not mail
    assert answer(c,a.json()['recovery_id']).status_code==401
    with Session(e) as db: assert db.get(AccountSecurityState,u).consecutive_failures==1

def test_recovery_captcha_csrf_and_direct_access(final):
    c,_,_,mail,_,_=final
    assert begin(c,token='bad').status_code==400
    assert c.post('/api/auth/forgot-password',json={'username':'testuser','captcha_token':'valid'}).status_code==403
    assert change(c,'NewPassword123!').status_code==401
    assert otp(c,str(uuid4()),'123456').status_code==400
    assert not mail

def test_recovery_otp_wrong_and_replay(final):
    c,e,u,mail,_,_=final
    cid,code=start_reset(final)
    wrong='000000' if code!='000000' else '111111'
    for _ in range(3): assert otp(c,cid,wrong).status_code==400
    assert otp(c,cid,code).status_code==400
    assert c.get('/api/auth/recovery/status').status_code==401

def test_recovery_resend_invalidates_old_code(final):
    c,e,u,mail,_,_=final
    cid,code=start_reset(final)
    assert post(c,'recovery/resend',{'challenge_id':cid,'captcha_token':'valid'}).status_code==429
    with Session(e) as db,db.begin():
        for row in db.scalars(select(OtpChallenge)): row.created_at=datetime.now(timezone.utc)-timedelta(seconds=100)
    r=post(c,'recovery/resend',{'challenge_id':cid,'captcha_token':'valid'}); assert r.status_code==200,r.text
    assert otp(c,cid,code).status_code==400
    assert otp(c,r.json()['challenge_id'],mail[-1][2]).status_code==200

def test_vault_owner_csrf_encryption(final):
    c,e,u,_,_,_=final
    path='/api/vault/note'
    assert c.get(path).status_code==401
    finish(final)
    assert c.put(path,json={'note':'private test note'}).status_code==403
    r=c.put(path,json={'note':'private test note'},headers=auth_headers(c)); assert r.status_code==200,r.text
    assert r.headers['cache-control']=='no-store'
    assert c.get(path).json()['note']=='private test note'
    cfg=app.dependency_overrides[get_settings]()
    with Session(e) as db:
        raw=db.get(VaultNote,u).ciphertext
        assert 'private test note' not in raw
        assert decrypt_note(raw,u,cfg)=='private test note'
        assert encrypt_note('private test note',u,cfg)!=raw
        with pytest.raises(InvalidTag): decrypt_note(raw,uuid4(),cfg)
        with pytest.raises(InvalidTag): decrypt_note(raw,u,cfg.model_copy(update={'vault_encryption_key':__import__('pydantic').SecretStr('c'*64)}))
    assert c.put(path,json={'note':'x','user_id':str(uuid4())},headers=auth_headers(c)).status_code==422

def test_monitoring_access_and_patterns(final):
    c,e,u,_,_,_=final; path='/api/admin/monitoring'
    assert c.get(path).status_code==401
    finish(final)
    assert c.get(path).status_code==403
    at=datetime.now(timezone.utc)
    with Session(e) as db,db.begin():
        db.get(User,u).role='admin'
        for i in range(10): db.add(ActivityLog(event_type='LOGIN_FAILED',username_typed='<script>alert(1)</script>',ip_address='192.0.2.1',created_at=at-timedelta(minutes=i),details={}))
        for i in (2,3): db.add(ActivityLog(event_type='LOGIN_FAILED',username_typed='<script>alert(1)</script>',ip_address=f'192.0.2.{i}',created_at=at,details={}))
        for i in range(5): db.add(ActivityLog(event_type='OTP_FAILED',user_id=u,created_at=at-timedelta(minutes=i),details={}))
        off=at.astimezone(__import__('zoneinfo').ZoneInfo('Asia/Manila')).replace(hour=1,minute=0,second=0,microsecond=0)
        if off>at: off-=timedelta(days=1)
        db.add(ActivityLog(event_type='LOGIN_SUCCESS',user_id=u,created_at=off.astimezone(timezone.utc),details={}))
    with Session(e) as db,db.begin():
        scanned,rows,new=run_monitor(db,at+timedelta(seconds=1)); assert new==4,rows
        assert run_monitor(db,at+timedelta(seconds=1))[2]==0
    r=c.get(path,params={'event_type':'LOGIN_FAILED','ip':'192.0.2.1'}); assert r.status_code==200,r.text
    data=r.json(); assert len(data['failed_logins_per_hour'])==24 and len(data['flags'])==4
    assert data['top_ips'][0]['failures']==10
    assert len(data['recent_events'])==10
    assert data['recent_events'][0]['username_typed']=='<script>alert(1)</script>'
    assert r.headers['content-type'].startswith('application/json')
    with Session(e) as db:
        assert db.scalar(select(ActivityLog).where(ActivityLog.event_type=='ADMIN_VIEWED_DASHBOARD'))
        assert db.scalar(select(ActivityLog).where(ActivityLog.event_type=='ADMIN_ACCESS_DENIED'))


def test_shared_lockout_and_recovery_audit(final):
    c,e,u,mail,alerts,_=final
    for _ in range(3):
        r=begin(c); assert r.status_code==200
        assert answer(c,r.json()['recovery_id'],'Wrong').status_code==401
    with Session(e) as db:
        state=db.get(AccountSecurityState,u)
        assert state.consecutive_failures==3 and state.lockout_tier==1 and state.locked_until
        assert len(db.scalars(select(ActivityLog).where(ActivityLog.event_type=='RESET_ANSWER_FAILED')).all())==3
    assert len(alerts)==1
    assert login(c).status_code==401
    assert answer(c,begin(c).json()['recovery_id']).status_code==401
    assert not mail


def test_reset_grant_expiration(final):
    c,e,u,mail,alerts,_=final
    grant(final)
    with Session(e) as db,db.begin():
        row=db.scalar(select(PasswordResetGrant)); row.expires_at=datetime.now(timezone.utc)-timedelta(seconds=1)
    assert c.get('/api/auth/recovery/status').status_code==401
    assert change(c,'AnotherPassword123!').status_code==401


def test_purpose_isolation(final):
    c,e,u,mail,alerts,_=final
    r=login(c); assert r.status_code==200
    cid,code=r.json()['challenge_id'],mail[-1][2]
    assert otp(c,cid,code).status_code==400
    assert c.get('/api/auth/recovery/status').status_code==401
    from test_login_api import verify
    assert verify(c,cid,code).status_code==200


def test_recent_passwords_and_history_pruning(final):
    from app.password_security import hash_password
    c,e,u,mail,alerts,_=final
    at=datetime.now(timezone.utc)
    with Session(e) as db,db.begin():
        for i,p in enumerate(('OlderPassword123!','OldestPassword123!'),start=1):
            db.add(PasswordHistory(user_id=u,password_hash=hash_password(p),changed_at=at-timedelta(days=i)))
    grant(final)
    for p in ('OlderPassword123!','OldestPassword123!','ExamplePassword123!'):
        assert change(c,p).status_code==400
    assert change(c,'NewPassword123!').status_code==200
    with Session(e) as db:
        rows=db.scalars(select(PasswordHistory).where(PasswordHistory.user_id==u)).all()
        assert len(rows)==3
        assert not any(verify_password(r.password_hash,'OldestPassword123!') for r in rows)


def test_vault_key_required(final):
    c,e,u,mail,alerts,_=final
    finish(final)
    app.dependency_overrides[get_settings]().vault_encryption_key=None
    assert c.put('/api/vault/note',json={'note':'test'},headers=auth_headers(c)).status_code==503
    with Session(e) as db: assert db.get(VaultNote,u) is None


def test_monitoring_script_is_not_an_http_route(final):
    c,*_=final
    assert c.get('/app/monitor.py').status_code==404
    assert c.get('/scripts/monitor.php').status_code==404
