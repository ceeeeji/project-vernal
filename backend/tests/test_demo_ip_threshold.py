"""Reduced IP threshold applies only to explicitly configured active demos."""
from datetime import datetime, timedelta, timezone
import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import AccountSecurityState, ActivityLog, IpBlock
from test_registration_api import context
from test_login_security import login_context
from test_login_api import live, login
from test_dynamic_security_timers import seed, utc


def test_three_failures_lock_account_and_ip_for_ten_seconds(live):
    c, e, uid, mail, alerts, _ = live
    settings = seed(e, enabled=True, lockout_tier1_seconds=10,
                    lockout_tier2_seconds=10, lockout_tier3_seconds=10,
                    ip_block_seconds=10, ip_failure_window_seconds=600)
    settings.demo_ip_failure_threshold = 3
    for i, identifier in enumerate(('testuser', 'test@example.com', 'testuser')):
        r = login(c, username=identifier, password='WrongPassword123!')
        assert r.status_code == (429 if i == 2 else 401), r.text
    assert r.headers['Retry-After'] == '10'
    assert login(c).status_code == 429
    assert not mail and len(alerts) == 1
    with Session(e) as db, db.begin():
        state = db.get(AccountSecurityState, uid)
        block = db.scalar(select(IpBlock))
        assert state.consecutive_failures == 3 and state.lockout_tier == 1
        assert utc(state.locked_until) - utc(state.updated_at) == timedelta(seconds=10)
        assert block.failure_count == 3
        assert utc(block.blocked_until) - utc(block.created_at) == timedelta(seconds=10)
        assert db.scalar(select(ActivityLog).where(ActivityLog.event_type=='IP_BLOCKED')) is not None
        # Simulate passage of time, without changing production data or sleeping.
        expired = datetime.now(timezone.utc) - timedelta(seconds=1)
        state.locked_until = expired
        block.blocked_until = expired
    assert login(c).status_code == 200


@pytest.mark.parametrize('environment,permission,enabled', [('development', True, False), ('production', True, True), ('development', False, True)])
def test_normal_threshold_unchanged(live, environment, permission, enabled):
    c, e, _, _, _, _ = live
    settings = seed(e, enabled=enabled)
    settings.app_env = environment
    settings.allow_security_demo_mode = permission
    settings.demo_ip_failure_threshold = 3
    if environment == 'production':
        c.base_url = httpx.URL('https://testserver')
    for i in range(10):
        r = login(c, username='unknownuser', password='WrongPassword123!')
        assert r.status_code == (429 if i == 9 else 401), r.text
    assert r.headers['Retry-After'] == '600'
