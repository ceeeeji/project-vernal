"""Phase 3C tests: sequential SQLite and PostgreSQL statement/guard checks.

No live PostgreSQL server or actual SMTP/CAPTCHA requests are used here.
"""
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session

from app.login_ip_block import (IpPolicyError, _advisory_key, _lock_ip,
                                _lock_statement, lock_and_check_ip,
                                normalize_client_ip, record_ip_login_failure)
from app.login_security import CredentialCheck, LoginRequest, record_login_failure
from app.models import ActivityLog, IpBlock
from test_login_security import context, login_context

AT = datetime(2026, 11, 26, tzinfo=timezone.utc)
IP = '192.0.2.10'
OTHER = '192.0.2.11'


@pytest.fixture
def policy_db(login_context):
    _, engine, user_id, _ = login_context
    IpBlock.__table__.create(engine)
    return engine, user_id


def failure(policy_db, at=AT, *, ip=IP, username='Unknown1', known=False):
    engine, uid = policy_db
    with Session(engine) as db, db.begin():
        before = lock_and_check_ip(db, ip, now=at)
        if before.blocked:
            return before
        return record_ip_login_failure(db, LoginRequest(username=username,
                      password='DummyPassword123!', captcha_token='dummy-token'),
                      result=CredentialCheck(uid if known else None, False),
                      client_ip=ip, user_agent='test-agent', now=at)


def events(engine, event):
    with Session(engine) as db:
        return db.scalars(select(ActivityLog).where(ActivityLog.event_type == event)
                          .order_by(ActivityLog.id)).all()


def block(policy_db, ip=IP, at=AT):
    return [failure(policy_db, at + timedelta(seconds=i), ip=ip,
                    username=f'Unknown{i}', known=(i == 0)) for i in range(10)]


def test_tenth_failure_blocks_across_different_usernames(policy_db):
    outcomes = block(policy_db)
    assert not any(x.blocked for x in outcomes[:9])
    assert outcomes[-1].newly_blocked and outcomes[-1].retry_after_seconds == 600
    engine, uid = policy_db
    failures = events(engine, 'LOGIN_FAILED')
    assert [r.username_typed for r in failures] == [f'Unknown{i}' for i in range(10)]
    assert failures[0].user_id == uid and failures[1].user_id is None
    assert all(r.ip_address == IP for r in failures)
    logs = events(engine, 'IP_BLOCKED')
    assert len(logs) == 1 and logs[0].details == {'failure_count': 10, 'window_seconds': 600, 'block_seconds': 600}
    with Session(engine) as db:
        saved = db.scalars(select(IpBlock)).one()
        assert saved.failure_count == 10 and saved.ip_address == IP
        assert saved.blocked_until.replace(tzinfo=timezone.utc) == AT + timedelta(seconds=609)


def test_other_ip_is_not_blocked(policy_db):
    block(policy_db)
    assert not failure(policy_db, AT + timedelta(seconds=10), ip=OTHER).blocked
    with Session(policy_db[0]) as db, db.begin():
        assert not lock_and_check_ip(db, OTHER, now=AT+timedelta(seconds=10)).blocked
        assert lock_and_check_ip(db, IP, now=AT+timedelta(seconds=10)).blocked


def test_active_block_persists_and_does_not_extend(policy_db):
    block(policy_db)
    result = failure(policy_db, AT + timedelta(seconds=10))
    assert result.blocked and not result.newly_blocked and result.retry_after_seconds == 599
    engine, _ = policy_db
    with Session(engine) as db, db.begin():
        # Even if called incorrectly after a block, do not append another failure.
        status = record_ip_login_failure(db, LoginRequest(username='Unknown1', password='DummyPassword123!'),
                                  result=CredentialCheck(None, False), client_ip=IP, now=AT+timedelta(seconds=20))
        assert status.retry_after_seconds == 589
    assert len(events(engine, 'LOGIN_FAILED')) == 10
    assert len(events(engine, 'IP_BLOCKED')) == 1
    with Session(engine) as db:
        assert len(db.scalars(select(IpBlock)).all()) == 1


def test_exact_expiration_and_next_block(policy_db):
    block(policy_db)
    end = AT + timedelta(seconds=609)
    engine, _ = policy_db
    with Session(engine) as db, db.begin():
        assert lock_and_check_ip(db, IP, now=end-timedelta(milliseconds=1)).retry_after_seconds == 1
        assert not lock_and_check_ip(db, IP, now=end).blocked
    assert not failure(policy_db, end).blocked
    for i in range(1, 9):
        assert not failure(policy_db, end+timedelta(seconds=i)).blocked
    assert failure(policy_db, end+timedelta(seconds=9)).newly_blocked
    with Session(engine) as db:
        assert len(db.scalars(select(IpBlock)).all()) == 2  # historical records retained


def test_rolling_window_excludes_exact_lower_boundary(policy_db):
    failure(policy_db, AT)
    for i in range(1, 9):
        failure(policy_db, AT+timedelta(seconds=i))
    assert not failure(policy_db, AT+timedelta(minutes=10)).blocked
    assert failure(policy_db, AT+timedelta(minutes=10, milliseconds=1)).newly_blocked


def test_failure_just_inside_window_counts(policy_db):
    for i in range(9):
        failure(policy_db, AT+timedelta(seconds=i))
    assert failure(policy_db, AT+timedelta(minutes=10)-timedelta(milliseconds=1)).newly_blocked


def test_only_login_failures_count(policy_db):
    engine, _ = policy_db
    with Session(engine) as db, db.begin():
        for event in ['CAPTCHA_FAILED', 'OTP_FAILED', 'LOGIN_SUCCESS', 'LOCKOUT_TIER_1']:
            for _ in range(10):
                db.add(ActivityLog(event_type=event, ip_address=IP, details={}, created_at=AT))
    assert not failure(policy_db, AT).blocked
    assert len(events(engine, 'LOGIN_FAILED')) == 1


def test_future_timestamp_not_counted(policy_db):
    engine, _ = policy_db
    with Session(engine) as db, db.begin():
        for _ in range(9):
            db.add(ActivityLog(event_type='LOGIN_FAILED', ip_address=IP, details={}, created_at=AT+timedelta(seconds=1)))
    assert not failure(policy_db, AT).blocked


def test_rollback_tenth_failure_is_atomic(policy_db):
    for i in range(9):
        failure(policy_db, AT+timedelta(seconds=i))
    engine, _ = policy_db
    with Session(engine) as db:
        result = record_ip_login_failure(db, LoginRequest(username='Unknown1', password='DummyPassword123!'),
                            result=CredentialCheck(None, False), client_ip=IP, now=AT+timedelta(seconds=9))
        assert result.newly_blocked
        db.rollback()
    assert len(events(engine, 'LOGIN_FAILED')) == 9
    assert not events(engine, 'IP_BLOCKED')
    with Session(engine) as db:
        assert not db.scalars(select(IpBlock)).all()
    assert failure(policy_db, AT+timedelta(seconds=10)).newly_blocked


def test_ipv4_mapped_ipv6_cannot_split_counter(policy_db):
    for i in range(9):
        failure(policy_db, AT+timedelta(seconds=i), ip='::ffff:192.0.2.10')
    assert failure(policy_db, AT+timedelta(seconds=9), ip=IP).newly_blocked
    assert all(row.ip_address == IP for row in events(policy_db[0], 'LOGIN_FAILED'))


def test_equivalent_ipv6_addresses_cannot_split_counter(policy_db):
    for i in range(9):
        failure(policy_db, AT+timedelta(seconds=i), ip='2001:0db8:0000:0000:0000:0000:0000:0001')
    assert failure(policy_db, AT+timedelta(seconds=9), ip='2001:db8::1').newly_blocked


@pytest.mark.parametrize('invalid', [None, '', 'unknown', '192.0.2.1, 192.0.2.2', '192.0.2.1:80', '192.0.2.1/24', 'fe80::1%eth0'])
def test_invalid_client_identity_fails_closed(policy_db, invalid):
    with Session(policy_db[0]) as db, db.begin():
        with pytest.raises(IpPolicyError, match='Client IP unavailable'):
            lock_and_check_ip(db, invalid, now=AT)
    assert not events(policy_db[0], 'LOGIN_FAILED')


def test_naive_clock_rejected(policy_db):
    with Session(policy_db[0]) as db, db.begin():
        with pytest.raises(IpPolicyError, match='timestamp'):
            lock_and_check_ip(db, IP, now=AT.replace(tzinfo=None))


def test_noncredential_results_are_not_counted(policy_db):
    with Session(policy_db[0]) as db, db.begin():
        data = LoginRequest(username='Unknown1', password='DummyPassword123!')
        for result in [None, CredentialCheck(None, True)]:
            with pytest.raises(ValueError, match='rejected credential'):
                record_ip_login_failure(db, data, result=result, client_ip=IP, now=AT)
    assert not events(policy_db[0], 'LOGIN_FAILED')


def test_failure_timestamp_and_no_password_or_token_in_activity_log(policy_db, caplog):
    engine, _ = policy_db
    with Session(engine) as db, db.begin():
        data = LoginRequest(username='Unknown1', password='unique-password-secret', captcha_token='unique-token-secret')
        record_ip_login_failure(db, data, result=CredentialCheck(None, False), client_ip=IP,
                                user_agent='safe\nagent', now=AT)
    row = events(engine, 'LOGIN_FAILED')[0]
    assert row.created_at.replace(tzinfo=timezone.utc) == AT
    assert row.details == {'flow': 'login'} and row.user_agent == 'safe agent'
    visible = str(row.__dict__) + caplog.text
    assert 'unique-password-secret' not in visible and 'unique-token-secret' not in visible


def test_captcha_logger_still_works_without_timestamp(policy_db):
    with Session(policy_db[0]) as db, db.begin():
        record_login_failure(db, LoginRequest(username='Unknown1', password='DummyPassword123!'), result=None, ip_address=IP)
    assert len(events(policy_db[0], 'CAPTCHA_FAILED')) == 1
    assert not events(policy_db[0], 'LOGIN_FAILED')


def test_postgresql_advisory_lock_uses_parameterized_bigint():
    stmt = _lock_statement(IP).compile(dialect=postgresql.dialect())
    assert 'pg_advisory_xact_lock' in str(stmt) and 'BIGINT' in str(stmt)
    key = _advisory_key(IP)
    assert -(2**63) <= key < 2**63 and key in stmt.params.values()
    assert IP not in str(stmt)
    assert key == _advisory_key(normalize_client_ip('::ffff:192.0.2.10'))
    assert key != _advisory_key(OTHER)


def test_postgresql_lock_guard_executes_statement():
    db = MagicMock()
    db.get_bind().dialect.name = 'postgresql'
    db.connection().get_isolation_level.return_value = 'READ COMMITTED'
    db.connection().get_execution_options.return_value = {}
    _lock_ip(db, IP)
    db.execute.assert_called_once()
    assert 'pg_advisory_xact_lock' in str(db.execute.call_args.args[0])


@pytest.mark.parametrize('isolation,options', [('REPEATABLE READ', {}), ('SERIALIZABLE', {}), ('READ COMMITTED', {'isolation_level': 'AUTOCOMMIT'})])
def test_postgresql_unsupported_isolation_fails_closed(isolation, options):
    db = MagicMock()
    db.get_bind().dialect.name = 'postgresql'
    db.connection().get_isolation_level.return_value = isolation
    db.connection().get_execution_options.return_value = options
    with pytest.raises(IpPolicyError):
        _lock_ip(db, IP)
    db.execute.assert_not_called()
