"""Admin settings HTTP tests against disposable SQLite and fake providers."""
from datetime import datetime, timedelta, timezone
import pytest
from sqlalchemy import select, event
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from app.main import app
from app.models import ActivityLog, SecurityDemoConfig, SecuritySession, User
from app.registration_api import get_settings
from app.security_policy import DEMO_DEFAULT_TIMERS, NORMAL_TIMERS
from test_login_api import live, finish, auth_headers
from test_login_security import login_context
from test_registration_api import context, csrf_headers

PATH = '/api/admin/security-demo'

def payload(enabled=True, **changes):
    return {'enabled': enabled, 'demo_timers': {**DEMO_DEFAULT_TIMERS.model_dump(), **changes}}

@pytest.fixture
def admin(live):
    c,e,u,_,_,_=live
    SecurityDemoConfig.__table__.create(e)
    with Session(e) as db, db.begin():
        db.add(SecurityDemoConfig(id=1))
        db.get(User,u).role='admin'
    settings=app.dependency_overrides[get_settings]()
    settings.allow_security_demo_mode=True
    settings.app_env='development'
    finish(live)
    return c,e,u,settings

def update(c, data):
    return c.put(PATH,json=data,headers=auth_headers(c))

def audit(e):
    with Session(e) as db:
        return db.scalars(select(ActivityLog).where(ActivityLog.event_type.like('ADMIN_DEMO_%')).order_by(ActivityLog.id)).all()

def test_normal_defaults_and_no_cache(admin):
    c,_,_,_=admin
    r=c.get(PATH)
    assert r.status_code==200 and r.headers['cache-control']=='no-store'
    assert r.json()=={'available':True,'enabled':False,'timers':NORMAL_TIMERS.model_dump(),'demo_timers':DEMO_DEFAULT_TIMERS.model_dump(),'ip_failure_threshold':10,'demo_ip_failure_threshold':3}

def test_enable_update_disable_and_audit(admin):
    c,e,u,_=admin
    data=payload(otp_expiration_seconds=45)
    r=update(c,data)
    assert r.status_code==200 and r.json()['timers']=={**data['demo_timers'], 'ip_failure_window_seconds': 600}
    assert r.json()['demo_timers']==data['demo_timers']
    assert c.get(PATH).json()==r.json()
    assert update(c,payload(otp_expiration_seconds=55)).status_code==200
    r=update(c,payload(False,otp_expiration_seconds=55))
    assert r.json()['timers']==NORMAL_TIMERS.model_dump()
    logs=audit(e)
    assert [x.event_type for x in logs]==['ADMIN_DEMO_MODE_ENABLED','ADMIN_DEMO_TIMERS_UPDATED','ADMIN_DEMO_MODE_DISABLED']
    assert all(x.user_id==u for x in logs)
    assert logs[0].details['after']==data and logs[0].details['before']==payload(False)
    assert logs[-1].details['after']==payload(False,otp_expiration_seconds=55)

def test_noop_no_audit(admin):
    c,e,_,_=admin
    assert update(c,payload(False)).status_code==200
    assert not audit(e)

def test_anonymous_denied(admin):
    c,e,_,_=admin
    h=auth_headers(c)
    c.cookies.clear()
    assert c.get(PATH).status_code==401
    assert c.put(PATH,json=payload(),headers=h).status_code==403
    assert not audit(e)

def test_role_checked_on_every_request(admin):
    c,e,u,_=admin
    h=auth_headers(c)
    with Session(e) as db,db.begin():
        db.get(User,u).role='user'
    assert c.get(PATH).status_code==403
    assert c.put(PATH,json=payload(),headers=h).status_code==403
    assert not audit(e)

def test_csrf_required(admin):
    c,e,_,_=admin
    assert c.put(PATH,json=payload()).status_code==403
    assert c.put(PATH,json=payload(),headers=csrf_headers(c)).status_code==403
    assert not audit(e)

@pytest.mark.parametrize('env,permission',[('production',True),('development',False),('test',True)])
def test_gate(admin,env,permission):
    c,e,_,settings=admin
    h=auth_headers(c)
    settings.app_env=env;settings.allow_security_demo_mode=permission
    assert c.get(PATH).status_code==403
    assert c.put(PATH,json=payload(),headers=h).status_code==403
    assert not audit(e)

@pytest.mark.parametrize('value',[0,3601,1.5,'10',True,None])
def test_invalid_timer(admin,value):
    c,e,_,_=admin
    assert update(c,payload(session_idle_seconds=value)).status_code==422
    assert not audit(e)

def test_missing_or_extra_fields(admin):
    c,e,_,_=admin
    data=payload(); del data['demo_timers']['session_idle_seconds']
    assert update(c,data).status_code==422
    assert update(c,payload(otp_attempts=99)).status_code==422
    assert not audit(e)

def test_expired_session(admin):
    c,e,_,_=admin
    h=auth_headers(c)
    with Session(e) as db,db.begin():
        db.scalar(select(SecuritySession)).idle_expires_at=datetime.now(timezone.utc)-timedelta(seconds=1)
    assert c.get(PATH).status_code==401
    assert c.put(PATH,json=payload(),headers=h).status_code==401
    assert not audit(e)

def test_no_idle_extension_or_timer_integration_yet(admin):
    c,_,_,_=admin
    before=c.get('/api/auth/me').json()['idle_expires_at']
    assert c.get(PATH).status_code==200
    assert update(c,payload()).status_code==200
    assert c.get('/api/auth/me').json()['idle_expires_at']==before

def test_missing_row_fails_closed(admin):
    c,e,_,_=admin
    with Session(e) as db,db.begin(): db.delete(db.get(SecurityDemoConfig,1))
    assert c.get(PATH).status_code==503
    assert update(c,payload()).status_code==503
    assert not audit(e)

def test_audit_failure_rolls_back(admin):
    c,e,_,_=admin
    def fail(mapper, connection, target):
        if target.event_type.startswith('ADMIN_DEMO_'): raise SQLAlchemyError('simulated audit failure')
    event.listen(ActivityLog,'before_insert',fail)
    try:
        assert update(c,payload()).status_code==503
    finally:
        event.remove(ActivityLog,'before_insert',fail)
    assert c.get(PATH).json()['enabled'] is False
    assert not audit(e)

def test_openapi_contract(admin):
    c,_,_,_=admin
    p=c.get('/openapi.json').json()['paths'][PATH]
    assert p['get']['responses']['200']['content']['application/json']['schema']['$ref'].endswith('SecurityPolicySnapshot')
    assert p['put']['requestBody']['required']
    assert any(x['name']=='X-CSRF-Token' for x in p['put']['parameters'])
