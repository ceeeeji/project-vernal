"""Phase 3A tests with disposable DB and mocked provider, no real secrets."""
import asyncio
from datetime import datetime, timezone

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.login_security import (LoginRequest, check_login_credentials,
                                verify_login_captcha, record_login_failure)
from app.models import ActivityLog, User
from app.password_security import hash_password
from test_registration_api import context


@pytest.fixture
def login_context(context):
    client, engine, delivered, monkeypatch, api = context
    with Session(engine) as db, db.begin():
        user = User(username="testuser", email="test@example.com",
                    first_name="Test", family_name="User",
                    birthdate=datetime(2000, 1, 1).date(),
                    password_hash=hash_password("ExamplePassword123!"),
                    verified_at=datetime.now(timezone.utc),
                    privacy_notice_version="draft-v1",
                    privacy_consented_at=datetime.now(timezone.utc))
        db.add(user)
        db.flush()
        user_id = user.id
    return client, engine, user_id, monkeypatch


def attempt(**kwargs):
    return LoginRequest(**{"username": "testuser", "password": "ExamplePassword123!",
                           "captcha_token": "fake-token", **kwargs})


@pytest.mark.parametrize("username", ["testuser", "TESTUSER", "TestUser"])
def test_correct_password_verified_account(login_context, username):
    _, engine, user_id, _ = login_context
    with Session(engine) as db:
        result = check_login_credentials(db, attempt(username=username))
        assert result.accepted and result.account_id == user_id
        assert not db.new and not db.dirty


@pytest.mark.parametrize("username,password", [
    ("testuser", "WrongPassword123!"), ("unknownuser", "ExamplePassword123!"),
    ("testuser", "examplePassword123!"), ("testuser", "ExamplePassword123! "),
    ("' OR 1=1 --", "ExamplePassword123!"), ("testuser", "short"),
    ("", "ExamplePassword123!"), (" testuser", "ExamplePassword123!"),
])
def test_rejects_bad_credentials(login_context, username, password):
    _, engine, _, _ = login_context
    with Session(engine) as db:
        assert not check_login_credentials(db, attempt(username=username, password=password)).accepted


def test_unknown_username_executes_dummy_argon_verification(login_context):
    _, engine, _, monkeypatch = login_context
    import app.login_security as service
    original = service.verify_password
    calls = []
    def spy(digest, password):
        calls.append(digest == service._DUMMY_HASH)
        return original(digest, password)
    monkeypatch.setattr(service, "verify_password", spy)
    with Session(engine) as db:
        assert not check_login_credentials(db, attempt(username="unknownuser")).accepted
        assert not check_login_credentials(db, attempt(password="WrongPassword123!")).accepted
    assert calls == [True, False]


def test_unverified_account_cannot_pass(login_context):
    _, engine, user_id, _ = login_context
    with Session(engine) as db, db.begin():
        db.get(User, user_id).verified_at = None
    with Session(engine) as db:
        assert not check_login_credentials(db, attempt()).accepted


@pytest.mark.parametrize("action,expected", [("login", True), ("registration", False), ("registration_resend", False)])
def test_turnstile_action_binding(action, expected):
    config = Settings(_env_file=None, captcha_provider="turnstile", turnstile_secret_key="fake-secret")
    def handler(request):
        assert request.url.host == "challenges.cloudflare.com"
        return httpx.Response(200, json={"success": True, "hostname": "localhost", "action": action})
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await verify_login_captcha(attempt(), settings=config, client=client)
    assert asyncio.run(run()) is expected


@pytest.mark.parametrize("token", [None, ""])
def test_missing_login_captcha_never_calls_provider(token):
    config = Settings(_env_file=None, captcha_provider="turnstile", turnstile_secret_key="fake-secret")
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: pytest.fail("unexpected provider request"))) as client:
            return await verify_login_captcha(attempt(captcha_token=token), settings=config, client=client)
    assert asyncio.run(run()) is False


def test_failure_logs_exact_username_without_secrets(login_context):
    _, engine, user_id, _ = login_context
    bad = attempt(username="TESTUSER", password="WrongPassword123!")
    unknown = attempt(username="<script>alert(1)</script>")
    with Session(engine) as db, db.begin():
        for data in (bad, unknown):
            result = check_login_credentials(db, data)
            record_login_failure(db, data, result=result, ip_address="127.0.0.1", user_agent="test-browser")
        record_login_failure(db, bad, result=None)
    with Session(engine) as db:
        logs = db.scalars(select(ActivityLog).order_by(ActivityLog.id)).all()
        assert [r.event_type for r in logs] == ["LOGIN_FAILED", "LOGIN_FAILED", "CAPTCHA_FAILED"]
        assert [r.username_typed for r in logs] == ["TESTUSER", unknown.username, None]
        assert [r.user_id for r in logs] == [user_id, None, None]
        assert all(r.details == {"flow": "login"} for r in logs)
        assert logs[0].ip_address == "127.0.0.1"
        assert logs[0].user_agent == "test-browser"


def test_failure_logging_does_not_commit(login_context):
    _, engine, _, _ = login_context
    with Session(engine) as db:
        record_login_failure(db, attempt(), result=None)
        db.flush()
        db.rollback()
    with Session(engine) as db:
        assert db.scalars(select(ActivityLog)).all() == []


def test_no_login_route_or_session_yet(login_context):
    client, _, _, _ = login_context
    assert "/api/auth/login" not in client.get("/openapi.json").json()["paths"]
    assert client.post("/api/auth/login", json=attempt().model_dump()).status_code == 404


def test_request_repr_omits_credentials_and_token():
    data = attempt()
    assert data.password not in repr(data) and data.captcha_token not in repr(data)
    assert data.username not in repr(data)


@pytest.mark.parametrize("changes", [{"password": "x"*65}, {"username": "x"*256}, {"password": 123}, {"extra": "unexpected"}])
def test_bounded_strict_request(changes):
    with pytest.raises(ValidationError):
        attempt(**changes)
