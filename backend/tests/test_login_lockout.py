"""Phase 3B tests: disposable SQLite, mocked encrypted SMTP, no real credentials.

SQLite checks persistence and state transitions, not PostgreSQL FOR UPDATE behavior.
"""
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.login_lockout import (LockoutStateError, PendingLockoutAlert, _lock_state,
                               lock_and_check_account, record_account_failure,
                               reset_after_completed_login)
from app.models import AccountSecurityState, ActivityLog, User
from app.security_alerts import (AlertMailError, build_lockout_message,
                                 deliver_committed_alert, send_lockout_alert)
from test_login_security import login_context, context

AT = datetime(2026, 11, 26, 0, 0, tzinfo=timezone.utc)
URL = 'http://localhost:3000/forgot-password'


@pytest.fixture
def account(login_context):
    _, engine, user_id, _ = login_context
    with Session(engine) as db, db.begin():
        db.add(AccountSecurityState(user_id=user_id, consecutive_failures=0, lockout_tier=0))
    return engine, user_id


def attempt(account, at=AT, **kwargs):
    engine, user_id = account
    with Session(engine) as db, db.begin():
        return record_account_failure(db, user_id, now=at, **kwargs)


def advance(account, count):
    # Space actual failures out so all previous locks have expired.
    return [attempt(account, AT + timedelta(minutes=2*i)) for i in range(count)]


def test_progressive_thresholds_and_alert_once_per_tier(account):
    outcomes = advance(account, 12)
    assert [o.failed_attempts for o in outcomes] == list(range(1, 13))
    assert [o.retry_after_seconds for o in outcomes] == [0, 0, 15, 0, 0, 30, 0, 0, 60, 60, 60, 60]
    assert [o.show_forgot_password for o in outcomes] == [False] + [True]*11
    assert [(o.alert.tier, o.alert.failed_attempts) for o in outcomes if o.alert] == [(1, 3), (2, 6), (3, 9)]
    engine, _ = account
    with Session(engine) as db:
        logs = db.scalars(select(ActivityLog).order_by(ActivityLog.id)).all()
        assert [r.event_type for r in logs] == ['LOCKOUT_TIER_1', 'LOCKOUT_TIER_2', 'LOCKOUT_TIER_3'] + ['ACCOUNT_LOCKOUT_REAPPLIED']*3
        assert logs[0].details == {'tier': 1, 'failed_attempts': 3, 'lockout_seconds': 15}


def test_active_lockout_does_not_extend_or_increment(account):
    third = advance(account, 3)[-1]
    assert third.alert
    at = AT + timedelta(minutes=4, seconds=1)
    result = attempt(account, at)
    assert (result.failed_attempts, result.retry_after_seconds, result.alert) == (3, 14, None)
    engine, user_id = account
    with Session(engine) as db, db.begin():
        result = lock_and_check_account(db, user_id, now=at)
        assert result.locked and result.retry_after_seconds == 14


def test_countdown_rounds_up_and_expires_at_boundary(account):
    advance(account, 3)
    engine, user_id = account
    end = AT + timedelta(minutes=4, seconds=15)
    with Session(engine) as db, db.begin():
        assert lock_and_check_account(db, user_id, now=end-timedelta(milliseconds=10)).retry_after_seconds == 1
        assert not lock_and_check_account(db, user_id, now=end).locked
    result = attempt(account, end)
    assert result.failed_attempts == 4 and not result.locked


def test_reset_only_after_completed_login(account):
    advance(account, 3)
    engine, user_id = account
    with Session(engine) as db, db.begin():
        with pytest.raises(LockoutStateError, match='locked'):
            reset_after_completed_login(db, user_id, now=AT+timedelta(minutes=4))
    with Session(engine) as db, db.begin():
        reset_after_completed_login(db, user_id, now=AT+timedelta(minutes=5))
    with Session(engine) as db, db.begin():
        status = lock_and_check_account(db, user_id, now=AT+timedelta(minutes=5))
        assert (status.failed_attempts, status.tier, status.locked, status.show_forgot_password) == (0, 0, False, False)
    assert advance(account, 3)[-1].alert.tier == 1


def test_rollback_preserves_count_and_does_not_log_tier(account):
    advance(account, 2)
    engine, user_id = account
    with Session(engine) as db:
        assert record_account_failure(db, user_id, now=AT+timedelta(minutes=4)).alert
        db.flush()
        db.rollback()
    with Session(engine) as db:
        state = db.get(AccountSecurityState, user_id)
        assert state.consecutive_failures == 2 and state.locked_until is None and state.lockout_tier == 0
        assert db.scalars(select(ActivityLog)).all() == []


def test_unknown_account_does_not_create_state_or_alert(account):
    engine, _ = account
    with Session(engine) as db, db.begin():
        assert record_account_failure(db, None, now=AT) is None
    with Session(engine) as db:
        assert len(db.scalars(select(AccountSecurityState)).all()) == 1
        assert db.scalars(select(ActivityLog)).all() == []


def test_missing_state_fails_closed(login_context):
    _, engine, user_id, _ = login_context
    with Session(engine) as db, db.begin():
        with pytest.raises(LockoutStateError, match='unavailable'):
            lock_and_check_account(db, user_id, now=AT)


def test_unverified_account_no_alert_email(account):
    engine, user_id = account
    with Session(engine) as db, db.begin():
        db.get(User, user_id).verified_at = None
    result = advance(account, 3)[-1]
    assert result.locked and result.alert is None


def test_uses_postgresql_for_update():
    db = MagicMock()
    _lock_state(db, __import__('uuid').uuid4())
    stmt = db.execute.call_args.args[0]
    assert 'FOR UPDATE' in str(stmt.compile(dialect=postgresql.dialect()))
    assert stmt.get_execution_options()['populate_existing'] is True


def test_sanitized_alert_metadata(account):
    advance(account, 2)
    result = attempt(account, AT+timedelta(minutes=4), ip_address='bad ip', user_agent='Browser\r\nDevice')
    assert result.alert.ip_address is None and result.alert.user_agent == 'Browser  Device'
    assert result.alert.recipient not in repr(result.alert)


@pytest.fixture
def cfg():
    return Settings(_env_file=None, smtp_username='sender@example.com', smtp_password='fake-secret',
                    smtp_from_address='sender@example.com', smtp_security='starttls')


@pytest.fixture
def pending(account):
    advance(account, 2)
    return attempt(account, AT+timedelta(minutes=4), ip_address='127.0.0.1', user_agent='Test browser').alert


def test_alert_message_has_required_content_without_secrets(cfg, pending):
    message = build_lockout_message(pending, settings=cfg, reset_url=URL)
    body = message.get_body(preferencelist=("plain",)).get_content()
    assert message['Subject'] == 'Vernal — Account temporarily locked'
    assert message['To'] == pending.recipient
    for text in ['Failed attempts: 3', '2026-11-26 08:04:00 AM Philippine time', '127.0.0.1', 'Test browser']:
        assert text in body
    assert 'fake-secret' not in body and 'ExamplePassword123!' not in body


@pytest.mark.parametrize('url', [URL, 'https://user:pass@example.com/reset', 'http://example.com/reset',
                                 'javascript:alert(1)', 'https://example.com/reset?token=secret', ''])
def test_lockout_message_has_no_reset_link(cfg, pending, url):
    message = build_lockout_message(pending, settings=cfg, reset_url=url)
    plain = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    assert 'open Vernal directly' in plain and 'open Vernal directly' in html
    assert '<a ' not in html and 'href=' not in html
    if url:
        assert url not in plain and url not in html


def test_production_lockout_alert_does_not_depend_on_local_reset_url(cfg, pending):
    message = build_lockout_message(pending, settings=cfg.model_copy(update={'app_env': 'production'}), reset_url=URL)
    assert URL not in message.get_body(preferencelist=("plain",)).get_content()


def test_smtp_starttls_and_log_after_commit(account, cfg, pending):
    engine, _ = account
    with patch('app.security_alerts.smtplib.SMTP') as factory:
        assert deliver_committed_alert(pending, settings=cfg, reset_url=URL, session_factory=sessionmaker(engine))
        smtp = factory.return_value.__enter__.return_value
        calls = [c[0] for c in smtp.method_calls]
        assert calls.index('starttls') < calls.index('login') < calls.index('send_message')
    with Session(engine) as db:
        logs = db.scalars(select(ActivityLog).order_by(ActivityLog.id)).all()
        assert [r.event_type for r in logs] == ['LOCKOUT_TIER_1', 'ALERT_EMAIL_SENT']
        assert logs[-1].details == {'reason': 'lockout', 'tier': 1, 'failed_attempts': 3, 'lockout_seconds': 15}


def test_smtp_ssl(cfg, pending):
    with patch('app.security_alerts.smtplib.SMTP_SSL') as factory:
        send_lockout_alert(pending, settings=cfg.model_copy(update={'smtp_security': 'ssl'}), reset_url=URL)
        smtp = factory.return_value.__enter__.return_value
        smtp.send_message.assert_called_once()
        smtp.starttls.assert_not_called()


def test_smtp_failure_does_not_undo_lockout(account, cfg, pending):
    engine, user_id = account
    with patch('app.security_alerts.smtplib.SMTP', side_effect=OSError('sensitive provider error')):
        assert not deliver_committed_alert(pending, settings=cfg, reset_url=URL, session_factory=sessionmaker(engine))
    with Session(engine) as db:
        state = db.get(AccountSecurityState, user_id)
        assert state.consecutive_failures == 3 and state.lockout_tier == 1
        logs = db.scalars(select(ActivityLog).order_by(ActivityLog.id)).all()
        assert logs[-1].event_type == 'ALERT_EMAIL_FAILED'
        assert 'sensitive provider error' not in str(logs[-1].details)


def test_plain_smtp_refused(cfg, pending):
    with pytest.raises(AlertMailError, match='Encrypted'):
        send_lockout_alert(pending, settings=cfg.model_copy(update={'smtp_security': 'none'}), reset_url=URL)


def test_alert_uses_effective_duration_and_escapes_metadata(account, cfg):
    from app.security_policy import NORMAL_TIMERS
    advance(account, 2)
    pending = attempt(account, AT + timedelta(minutes=4), timers=NORMAL_TIMERS.model_copy(update={"lockout_tier1_seconds": 10}), user_agent='<script>alert(1)</script>').alert
    assert pending.lockout_seconds == 10
    message = build_lockout_message(pending, settings=cfg, reset_url=URL)
    plain = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    assert 'temporarily locked for 10 seconds' in plain
    assert '2026-11-26 08:04:10 AM Philippine time' in plain
    assert 'Lockout duration: 10 seconds' in html
    assert '&lt;script&gt;' in html and '<script>' not in html
    assert message.is_multipart()
