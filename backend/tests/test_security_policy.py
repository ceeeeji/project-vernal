import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import SecurityDemoConfig
from app.security_policy import (DEMO_DEFAULT_TIMERS, NORMAL_TIMERS, SecurityTimers,
                                 SecurityPolicyUnavailable, read_security_policy)


def config(**changes):
    return Settings(_env_file=None, **{'app_env': 'development', 'allow_security_demo_mode': True, **changes})


@pytest.fixture
def engine():
    e = create_engine('sqlite://')
    SecurityDemoConfig.__table__.create(e)
    with Session(e) as db, db.begin():
        db.add(SecurityDemoConfig(id=1))
    yield e
    e.dispose()


def test_normal_durations_are_exact():
    assert tuple(NORMAL_TIMERS.model_dump().values()) == (300,60,900,15,30,60,600,600,900)
    assert set(DEMO_DEFAULT_TIMERS.model_dump().values()) == {10}


def test_default_permission_off(monkeypatch):
    monkeypatch.delenv("ALLOW_SECURITY_DEMO_MODE", raising=False)
    assert Settings(_env_file=None).allow_security_demo_mode is False


@pytest.mark.parametrize('environment,permission', [('development',False),('production',True),('staging',True),('test',True)])
def test_disabled_policy_never_reads_database(environment, permission):
    policy = read_security_policy(None, config(app_env=environment, allow_security_demo_mode=permission))
    assert not policy.available and not policy.enabled and policy.timers == NORMAL_TIMERS


def test_seed_defaults(engine):
    with Session(engine) as db:
        policy = read_security_policy(db, config())
        assert policy.available and not policy.enabled
        assert policy.timers == NORMAL_TIMERS
        assert policy.demo_timers == DEMO_DEFAULT_TIMERS


def test_runtime_snapshot_and_restore(engine):
    with Session(engine) as db, db.begin():
        row = db.get(SecurityDemoConfig, 1)
        row.enabled = True
        row.otp_expiration_seconds = 25
        db.flush()
        policy = read_security_policy(db, config())
        assert policy.enabled and policy.timers.otp_expiration_seconds == 25
        assert policy.timers.session_idle_seconds == 10
    with Session(engine) as db, db.begin():
        assert read_security_policy(db, config()).timers.otp_expiration_seconds == 25
        db.get(SecurityDemoConfig, 1).enabled = False
        db.flush()
        restored = read_security_policy(db, config())
        assert restored.timers == NORMAL_TIMERS and restored.demo_timers.otp_expiration_seconds == 25


def test_production_ignores_enabled_row(engine):
    with Session(engine) as db, db.begin():
        db.get(SecurityDemoConfig, 1).enabled = True
        db.flush()
        assert read_security_policy(db, config(app_env='production')).timers == NORMAL_TIMERS


def test_missing_singleton(engine):
    with Session(engine) as db, db.begin():
        db.delete(db.get(SecurityDemoConfig,1))
        db.flush()
        with pytest.raises(SecurityPolicyUnavailable):
            read_security_policy(db, config())


@pytest.mark.parametrize('value',[0,-1,3601,1.5,'10',True,None])
def test_invalid_timer(value):
    with pytest.raises(ValidationError):
        SecurityTimers(otp_expiration_seconds=value)


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        SecurityTimers(otp_attempts=100)


def test_snapshot_immutable():
    with pytest.raises(ValidationError):
        NORMAL_TIMERS.otp_expiration_seconds = 1


@pytest.mark.parametrize('values',[{'id':2},{'id':1,'otp_expiration_seconds':0},{'id':1,'ip_block_seconds':3601}])
def test_database_constraints(values):
    e=create_engine('sqlite://')
    SecurityDemoConfig.__table__.create(e)
    try:
        with Session(e) as db, pytest.raises(IntegrityError):
            with db.begin():
                db.add(SecurityDemoConfig(**values))
    finally:
        e.dispose()


def test_only_one_row(engine):
    with Session(engine) as db, pytest.raises(IntegrityError):
        with db.begin():
            db.add(SecurityDemoConfig(id=1))
