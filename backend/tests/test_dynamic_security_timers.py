"""Dynamic policy regression tests. No real network, email or wall-clock waits."""
from datetime import datetime, timedelta, timezone
from uuid import UUID
from types import SimpleNamespace

import pytest
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.main import app
from app.models import AccountSecurityState, ActivityLog, IpBlock, OtpChallenge, SecurityDemoConfig, SecuritySession, User
from app.registration_api import get_settings
from app.security_policy import NORMAL_TIMERS, SecurityTimers
from app.otp_security import enforce_send_limits, OtpIssueError, issue_otp
from app.login_lockout import record_account_failure, lock_and_check_account
from app.login_ip_block import record_ip_login_failure, lock_and_check_ip
from app.login_security import CredentialCheck
from app.session_security import check_session
from test_registration_api import context, csrf_headers, registration_data
from test_login_security import login_context, attempt
from test_login_api import live, login, verify, auth_headers, start
from test_admin_security_api import admin, update, payload, PATH

AT = datetime(2026, 11, 26, 0, 0, tzinfo=timezone.utc)
IP = '192.0.2.99'


def utc(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace('Z', '+00:00'))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def configure(engine, **values):
    with Session(engine) as db, db.begin():
        row = db.get(SecurityDemoConfig, 1)
        for name, value in values.items():
            setattr(row, name, value)


def seed(engine, **values):
    SecurityDemoConfig.__table__.create(engine)
    with Session(engine) as db, db.begin():
        db.add(SecurityDemoConfig(id=1, **values))
    settings = app.dependency_overrides[get_settings]()
    settings.app_env = 'development'
    settings.allow_security_demo_mode = True
    return settings


def test_admin_update_affects_new_login_otp_and_preserves_existing_session(admin):
    c,e,u,_=admin
    original = c.get('/api/auth/me').json()['idle_expires_at']
    assert update(c,payload(otp_expiration_seconds=90, otp_resend_cooldown_seconds=17, session_idle_seconds=75)).status_code==200
    assert c.get('/api/auth/me').json()['idle_expires_at']==original
    with Session(e) as db,db.begin():
        db.scalar(select(OtpChallenge)).created_at=datetime.now(timezone.utc)-timedelta(seconds=1000)
    r=login(c)
    assert r.status_code==200,r.text
    j=r.json()
    with Session(e) as db:
        row=db.get(OtpChallenge,UUID(j['challenge_id']))
        assert utc(j['expires_at'])-utc(row.created_at)==timedelta(seconds=90)
        assert utc(j['next_resend_at'])-utc(row.created_at)==timedelta(seconds=17)
    assert update(c,payload(False)).status_code==200
    with Session(e) as db:
        assert utc(db.get(OtpChallenge,UUID(j['challenge_id'])).expires_at)==utc(j['expires_at'])


def test_login_otp_and_session_use_effective_demo_settings(live):
    c,e,u,mail,_,_=live
    seed(e,enabled=True,otp_expiration_seconds=73,otp_resend_cooldown_seconds=13,session_idle_seconds=55)
    r=login(c); assert r.status_code==200,r.text
    j=r.json()
    with Session(e) as db:
        row=db.get(OtpChallenge,UUID(j['challenge_id']))
        assert utc(row.expires_at)-utc(row.created_at)==timedelta(seconds=73)
        assert utc(j['next_resend_at'])-utc(row.created_at)==timedelta(seconds=13)
    v=verify(c,j['challenge_id'],mail[-1][2]); assert v.status_code==200,v.text
    with Session(e) as db:
        s=db.scalar(select(SecuritySession))
        assert utc(s.idle_expires_at)-utc(s.last_activity_at)==timedelta(seconds=55)
    configure(e,session_idle_seconds=39)
    original=v.json()['idle_expires_at']
    assert c.get('/api/auth/me').json()['idle_expires_at']==original
    touch=c.post('/api/auth/session/activity',headers=auth_headers(c))
    assert touch.status_code==200
    with Session(e) as db:
        s=db.scalar(select(SecuritySession))
        assert utc(s.idle_expires_at)-utc(s.last_activity_at)==timedelta(seconds=39)


def test_expired_session_not_revived_when_demo_disabled(admin):
    c,e,_,_=admin
    assert update(c,payload(session_idle_seconds=10)).status_code==200
    h=auth_headers(c)
    assert c.post('/api/auth/session/activity',headers=h).status_code==200
    with Session(e) as db,db.begin():
        db.scalar(select(SecuritySession)).idle_expires_at=datetime.now(timezone.utc)-timedelta(seconds=1)
        db.get(SecurityDemoConfig,1).enabled=False
    assert c.get('/api/auth/me').status_code==401
    assert c.post('/api/auth/session/activity',headers=h).status_code==401
    assert c.get(PATH).status_code==401


@pytest.mark.parametrize('environment,permission,enabled', [('development',True,False),('production',True,True),('development',False,True)])
def test_normal_login_policy_when_demo_not_effective(live,environment,permission,enabled):
    c,e,_,mail,_,_=live
    settings=seed(e,enabled=enabled)
    settings.app_env=environment
    settings.allow_security_demo_mode=permission
    if environment == "production":
        c.base_url = httpx.URL("https://testserver")
    response=login(c)
    assert response.status_code==200,response.text
    j=response.json()
    with Session(e) as db:
        row=db.get(OtpChallenge,UUID(j['challenge_id']))
        assert utc(row.expires_at)-utc(row.created_at)==timedelta(seconds=300)
        assert utc(j['next_resend_at'])-utc(row.created_at)==timedelta(seconds=60)
    r=verify(c,j['challenge_id'],mail[-1][2]); assert r.status_code==200,r.text
    with Session(e) as db:
        s=db.scalar(select(SecuritySession)); assert utc(s.idle_expires_at)-utc(s.last_activity_at)==timedelta(seconds=900)


def test_registration_and_resend_use_demo_policy(context):
    c,e,mail,_,_=context
    seed(e,enabled=True,otp_expiration_seconds=90,otp_resend_cooldown_seconds=12,otp_resend_window_seconds=20)
    r=c.post('/api/auth/register',json=registration_data(),headers=csrf_headers(c)); assert r.status_code==201,r.text
    j=r.json(); cid=UUID(j['challenge_id'])
    with Session(e) as db,db.begin():
        old=db.get(OtpChallenge,cid)
        assert utc(old.expires_at)-utc(old.created_at)==timedelta(seconds=90)
        assert utc(j['next_resend_at'])-utc(old.created_at)==timedelta(seconds=12)
        # Old but still active, outside the shortened rolling window.
        old.created_at=datetime.now(timezone.utc)-timedelta(seconds=25)
    configure(e,otp_expiration_seconds=66,otp_resend_cooldown_seconds=9)
    r=c.post('/api/auth/resend-registration-otp',json={'challenge_id':str(cid),'captcha_token':'fake'},headers=csrf_headers(c))
    assert r.status_code==200,r.text
    with Session(e) as db:
        new=db.get(OtpChallenge,UUID(r.json()['challenge_id']))
        assert new.is_resend
        assert utc(new.expires_at)-utc(new.created_at)==timedelta(seconds=66)
        assert db.get(OtpChallenge,cid).superseded_at is not None


def test_login_resend_uses_current_policy_even_outside_short_window(live):
    c,e,_,mail,_,_=live
    seed(e,enabled=True,otp_expiration_seconds=90,otp_resend_cooldown_seconds=5,otp_resend_window_seconds=8)
    cid,code=start(live)
    body={'challenge_id':cid,'captcha_token':'fake-resend'}
    assert c.post('/api/auth/resend-login-otp',json=body,headers=csrf_headers(c)).status_code==429
    with Session(e) as db,db.begin():
        db.get(OtpChallenge,UUID(cid)).created_at=datetime.now(timezone.utc)-timedelta(seconds=15)
    configure(e,otp_expiration_seconds=75,otp_resend_cooldown_seconds=3)
    r=c.post('/api/auth/resend-login-otp',json=body,headers=csrf_headers(c)); assert r.status_code==200,r.text
    j=r.json()
    with Session(e) as db:
        new=db.get(OtpChallenge,UUID(j['challenge_id'])); assert new.is_resend
        assert utc(new.expires_at)-utc(new.created_at)==timedelta(seconds=75)
        assert utc(j['next_resend_at'])-utc(new.created_at)==timedelta(seconds=3)
    assert verify(c,cid,code).status_code==400


def test_cooldown_is_independent_of_shorter_rolling_window():
    timers=SecurityTimers(otp_resend_cooldown_seconds=30,otp_resend_window_seconds=10)
    sent=SimpleNamespace(created_at=AT-timedelta(seconds=15),is_resend=False)
    with pytest.raises(OtpIssueError) as err:
        enforce_send_limits([sent],now=AT,timers=timers)
    assert err.value.reason=='cooldown' and err.value.retry_after_seconds==15


def test_resend_count_window_and_retry_duration():
    timers=SecurityTimers(otp_resend_cooldown_seconds=1,otp_resend_window_seconds=10)
    history=[SimpleNamespace(created_at=AT-timedelta(seconds=i),is_resend=True) for i in (2,4,6)]
    with pytest.raises(OtpIssueError) as err:
        enforce_send_limits(history,now=AT,timers=timers)
    assert err.value.reason=='rate_limited' and err.value.retry_after_seconds==10
    enforce_send_limits(history,now=AT+timedelta(seconds=11),timers=timers)


def test_lockout_all_tiers_and_audit_use_selected_durations(live):
    c,e,u,_,alerts,_=live
    settings = seed(e,enabled=True,lockout_tier1_seconds=7,lockout_tier2_seconds=8,lockout_tier3_seconds=9,ip_failure_window_seconds=1)
    settings.demo_ip_failure_threshold = 10  # Standard progressive repeat rule, not the 3-attempt demo cycle.
    # Exercise the HTTP wiring; explicitly expire the lock between tiers.
    for i in range(1,11):
        r=login(c,password='WrongPassword123!'); assert r.status_code==401,r.text
        with Session(e) as db,db.begin():
            state=db.get(AccountSecurityState,u)
            if i in (3,6,9,10):
                duration={3:7,6:8,9:9,10:9}[i]
                assert utc(state.locked_until)-utc(state.updated_at)==timedelta(seconds=duration)
                state.locked_until=datetime.now(timezone.utc)-timedelta(seconds=1)
            # Keep the IP test separate, without deleting security logs.
            for row in db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOGIN_FAILED')):
                row.created_at=AT
    assert [a.tier for a in alerts]==[1,2,3]
    with Session(e) as db:
        logs=db.scalars(select(ActivityLog).where(ActivityLog.event_type.like('LOCKOUT_TIER_%')).order_by(ActivityLog.id)).all()
        assert [x.details['lockout_seconds'] for x in logs]==[7,8,9]


def test_ip_window_and_duration_follow_policy(live):
    c,e,_,_,_,_=live
    settings = seed(e,enabled=True,ip_failure_window_seconds=90,ip_block_seconds=18)
    settings.demo_ip_failure_threshold = 10
    # Outside the configured window, but inside the normal 10-minute window.
    with Session(e) as db,db.begin():
        for i in range(9):
            db.add(ActivityLog(event_type='LOGIN_FAILED',ip_address='192.0.2.30',created_at=datetime.now(timezone.utc)-timedelta(seconds=100),details={}))
    for i in range(10):
        r=login(c,username='unknownuser',password='WrongPassword123!')
        assert r.status_code==(429 if i==9 else 401),r.text
    assert r.headers['retry-after']=='18'
    with Session(e) as db:
        block=db.scalar(select(IpBlock)); assert utc(block.blocked_until)-utc(block.created_at)==timedelta(seconds=18)
        assert utc(block.created_at)-utc(block.window_started_at)==timedelta(seconds=90)
        event=db.scalar(select(ActivityLog).where(ActivityLog.event_type=='IP_BLOCKED'))
        assert event.details['window_seconds']==90 and event.details['block_seconds']==18
    configure(e,enabled=False)
    with Session(e) as db,db.begin():
        assert lock_and_check_ip(db,'192.0.2.30').blocked


def test_missing_policy_fails_closed_without_session_creation(live):
    c,e,_,mail,_,_=live
    seed(e,enabled=True)
    with Session(e) as db,db.begin(): db.delete(db.get(SecurityDemoConfig,1))
    r=login(c)
    assert r.status_code==503 and not mail
    with Session(e) as db:
        assert db.scalar(select(OtpChallenge)) is None
        assert db.scalar(select(SecuritySession)) is None


def test_expired_demo_otp_does_not_revive_on_return_to_normal(live):
    c,e,_,mail,_,_=live
    seed(e,enabled=True,otp_expiration_seconds=10)
    cid,code=start(live)
    with Session(e) as db,db.begin():
        row=db.get(OtpChallenge,UUID(cid))
        assert utc(row.expires_at)-utc(row.created_at)==timedelta(seconds=10)
        row.expires_at=datetime.now(timezone.utc)-timedelta(seconds=1)
        db.get(SecurityDemoConfig,1).enabled=False
    assert verify(c,cid,code).status_code==400
    assert c.get('/api/auth/me').status_code==401


def test_existing_lockout_deadline_survives_mode_change(live):
    c,e,u,_,_,_=live
    # Isolate account lockout from the demo IP threshold.
    settings = seed(e,enabled=True,lockout_tier1_seconds=10)
    settings.demo_ip_failure_threshold = 10
    for _ in range(3):
        assert login(c,password='WrongPassword123!').status_code==401
    with Session(e) as db,db.begin():
        state=db.get(AccountSecurityState,u)
        deadline=utc(state.locked_until)
        db.get(SecurityDemoConfig,1).enabled=False
    assert login(c).status_code==401
    with Session(e) as db:
        assert utc(db.get(AccountSecurityState,u).locked_until)==deadline
