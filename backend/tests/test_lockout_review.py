"""Regression coverage for a manual 3-attempt demo, including OTP endpoints."""
from datetime import datetime, timedelta, timezone
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import AccountSecurityState, ActivityLog, IpBlock, OtpChallenge
from test_registration_api import context, csrf_headers
from test_login_security import login_context
from test_login_api import live, login, verify, start
from test_dynamic_security_timers import seed
from test_admin_security_api import admin, update, payload, PATH


def test_demo_default_counts_spaced_attempts_and_blocks_otp(live):
    c, e, uid, mail, _, _ = live
    settings = seed(e, enabled=True, lockout_tier1_seconds=10,
                    lockout_tier2_seconds=10, lockout_tier3_seconds=10,
                    ip_failure_window_seconds=600, ip_block_seconds=10,
                    otp_expiration_seconds=300, otp_resend_cooldown_seconds=10)
    assert settings.demo_ip_failure_threshold == 3
    challenge, code = start(live)
    for i, identifier in enumerate(('testuser', 'test@example.com', 'testuser')):
        r = login(c, username=identifier, password='WrongPassword123!')
        assert r.status_code == (429 if i == 2 else 401), r.text
        if i < 2:
            assert r.headers['X-IP-Attempts-Remaining'] == str(2-i)
            with Session(e) as db, db.begin():
                for event in db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOGIN_FAILED')):
                    event.created_at -= timedelta(seconds=25)
    assert r.headers['Retry-After'] == '10'
    assert login(c).status_code == 429
    assert login(c, username='test@example.com').status_code == 429
    assert verify(c, challenge, code).status_code == 429
    assert c.post('/api/auth/resend-login-otp', json={'challenge_id':challenge, 'captcha_token':'fake-resend'}, headers=csrf_headers(c)).status_code == 429
    assert len(mail) == 1
    with Session(e) as db, db.begin():
        assert db.get(AccountSecurityState, uid).consecutive_failures == 3
        assert db.scalar(select(IpBlock)).failure_count == 3
        assert db.get(OtpChallenge, UUID(challenge)).consumed_at is None
        expired = datetime.now(timezone.utc)-timedelta(seconds=1)
        db.get(AccountSecurityState, uid).locked_until = expired
        db.scalar(select(IpBlock)).blocked_until = expired
    assert verify(c, challenge, code).status_code == 200


def test_admin_reports_effective_threshold(admin):
    c, _, _, settings = admin
    assert c.get(PATH).json()['ip_failure_threshold'] == 10
    active = update(c, payload(True, ip_failure_window_seconds=600, ip_block_seconds=10))
    assert active.status_code == 200
    assert active.json()['ip_failure_threshold'] == 3
    settings.demo_ip_failure_threshold = 10
    assert c.get(PATH).json()['ip_failure_threshold'] == 10
    assert update(c, payload(False)).json()['ip_failure_threshold'] == 10


def test_three_attempt_policy_cannot_lose_first_failure_during_captcha(live):
    c, e, uid, mail, _, _ = live
    settings = seed(e, enabled=True, ip_failure_window_seconds=10,
                    ip_block_seconds=10, lockout_tier1_seconds=10,
                    lockout_tier2_seconds=10, lockout_tier3_seconds=10)
    assert settings.demo_ip_failure_threshold == 3
    # Age disposable test rows to reproduce the 8s and 9s screenshot gaps.
    for i, identifier in enumerate(('testuser', 'test@example.com', 'testuser')):
        r = login(c, username=identifier, password='WrongPassword123!')
        assert r.status_code == (429 if i == 2 else 401), r.text
        if i < 2:
            assert r.headers['X-IP-Attempts-Remaining'] == str(2-i)
            with Session(e) as db, db.begin():
                for event in db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOGIN_FAILED')):
                    event.created_at -= timedelta(seconds=(8,9)[i])
    assert r.headers['Retry-After'] == '10'
    assert login(c).status_code == 429
    assert login(c, username='test@example.com').status_code == 429
    assert not mail
    with Session(e) as db:
        block = db.scalar(select(IpBlock))
        assert block.failure_count == 3
        assert (block.created_at - block.window_started_at).total_seconds() == 600
        assert db.get(AccountSecurityState, uid).consecutive_failures == 3
        assert db.scalar(select(OtpChallenge)) is None


def test_local_demo_activation_is_audited_and_guarded(live):
    import pytest
    from app.activate_lockout_demo import activate
    from app.models import SecurityDemoConfig
    _, e, _, _, _, _ = live
    settings = seed(e, enabled=False, ip_failure_window_seconds=10)
    with Session(e) as db, db.begin():
        settings.app_env = 'production'
        with pytest.raises(ValueError):
            activate(db, settings)
        assert not db.get(SecurityDemoConfig, 1).enabled
        settings.app_env = 'development'
        settings.demo_ip_failure_threshold = 10
        with pytest.raises(ValueError):
            activate(db, settings)
        settings.demo_ip_failure_threshold = 3
        policy = activate(db, settings)
        assert policy.enabled and policy.ip_failure_threshold == 3
        assert policy.timers.ip_failure_window_seconds == 600
        assert policy.timers.ip_block_seconds == 10
        assert policy.timers.otp_expiration_seconds == 300
        assert policy.timers.session_idle_seconds == 900
        assert policy.timers.otp_resend_cooldown_seconds == 10
        activate(db, settings)
    with Session(e) as db:
        assert len(db.scalars(select(ActivityLog).where(ActivityLog.event_type=='LOCAL_DEMO_LOCKOUT_CONFIGURED')).all()) == 1


def test_demo_restarts_allowance_after_each_ban_without_deleting_audit(live):
    from app import login_ip_block, login_lockout
    from sqlalchemy import func
    c, e, uid, mail, alerts, monkeypatch = live
    seed(e, enabled=True, ip_failure_window_seconds=600, ip_block_seconds=10,
         lockout_tier1_seconds=10, lockout_tier2_seconds=10, lockout_tier3_seconds=10)
    clock = datetime.now(timezone.utc)
    monkeypatch.setattr(login_ip_block, '_clock', lambda now: now or clock)
    monkeypatch.setattr(login_lockout, '_clock', lambda db, now: now or clock)
    # Four consecutive cycles, including a repeat after tier 3. Every event
    # stays inside the original 600-second window.
    for cycle in range(4):
        for i in range(3):
            response = login(c, password='WrongPassword123!')
            assert response.status_code == (429 if i == 2 else 401)
            if i < 2:
                assert response.headers['X-IP-Attempts-Remaining'] == str(2-i)
                with Session(e) as db:
                    state = db.get(AccountSecurityState, uid)
                    assert state.locked_until is None
                clock += timedelta(seconds=8)
        assert response.headers['Retry-After'] == '10'
        assert login(c).status_code == 429
        assert not mail
        clock += timedelta(seconds=10)  # exact boundary; next new failure counts
    with Session(e) as db:
        blocks = db.scalars(select(IpBlock).order_by(IpBlock.created_at)).all()
        assert [b.failure_count for b in blocks] == [3, 3, 3, 3]
        assert db.scalar(select(func.count(ActivityLog.id)).where(ActivityLog.event_type=='LOGIN_FAILED')) == 12
        assert db.get(AccountSecurityState, uid).consecutive_failures == 12
    assert len(alerts) == 4
    assert [a.failed_attempts for a in alerts] == [3, 6, 9, 12]
    assert all(a.lockout_seconds == 10 for a in alerts)


def test_normal_mode_keeps_rolling_window_even_after_short_existing_demo_ban(live):
    from app import login_ip_block
    from test_dynamic_security_timers import configure
    c, e, _, _, _, monkeypatch = live
    seed(e, enabled=True, ip_block_seconds=10, ip_failure_window_seconds=600)
    clock = datetime.now(timezone.utc)
    monkeypatch.setattr(login_ip_block, '_clock', lambda now: now or clock)
    for _ in range(3):
        r = login(c, username='unknownuser', password='WrongPassword123!')
        clock += timedelta(seconds=1)
    assert r.status_code == 429
    clock += timedelta(seconds=10)
    configure(e, enabled=False)
    r = login(c, username='unknownuser', password='WrongPassword123!')
    assert r.status_code == 401
    assert r.headers['X-IP-Attempts-Remaining'] == '6'  # old 3 + new 1


def test_existing_expired_sixteen_failure_ban_starts_fresh_demo_cycle(live):
    from sqlalchemy import func
    c, e, uid, mail, _, _ = live
    seed(e, enabled=True, ip_failure_window_seconds=600, ip_block_seconds=10,
         lockout_tier1_seconds=10, lockout_tier2_seconds=10, lockout_tier3_seconds=10)
    at = datetime.now(timezone.utc) - timedelta(seconds=12)
    with Session(e) as db, db.begin():
        for i in range(16):
            db.add(ActivityLog(event_type='LOGIN_FAILED', user_id=uid, ip_address='192.0.2.30',
                               details={'flow':'login'}, created_at=at-timedelta(seconds=16-i)))
        db.add(IpBlock(ip_address='192.0.2.30', created_at=at,
                       blocked_until=at+timedelta(seconds=10), failure_count=16,
                       window_started_at=at-timedelta(seconds=600)))
        state=db.get(AccountSecurityState, uid)
        state.consecutive_failures=16
        state.lockout_tier=3
        state.locked_until=at+timedelta(seconds=10)
        state.updated_at=at
        db.add(ActivityLog(event_type='ACCOUNT_LOCKOUT_REAPPLIED', user_id=uid,
                           ip_address='192.0.2.30', created_at=at,
                           details={'tier':3,'failed_attempts':16,'lockout_seconds':10}))
    for i in range(3):
        r=login(c,password='WrongPassword123!')
        assert r.status_code == (429 if i==2 else 401)
        if i<2:
            assert r.headers['X-IP-Attempts-Remaining']==str(2-i)
            with Session(e) as db:
                assert db.get(AccountSecurityState,uid).locked_until is None
    assert r.headers['Retry-After']=='10'
    assert login(c).status_code==429 and not mail
    with Session(e) as db:
        assert [b.failure_count for b in db.scalars(select(IpBlock).order_by(IpBlock.created_at))] == [16,3]
        assert db.scalar(select(func.count(ActivityLog.id)).where(ActivityLog.event_type=='LOGIN_FAILED'))==19
        assert db.get(AccountSecurityState,uid).consecutive_failures==19
