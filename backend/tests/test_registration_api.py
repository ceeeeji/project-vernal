"""FastAPI-level tests against a disposable in-memory database and fake SMTP.

SQLite compatibility hooks are test-only; PostgreSQL-specific constraints and
append-only triggers remain covered separately by schema/migration verification.
"""
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import BigInteger, CheckConstraint, DefaultClause, create_engine, event, select, text
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.config import Settings
from app.main import app
from app.models import (
    ActivityLog, AuthenticationAnswer, Base, OtpChallenge, PasswordHistory, User, AccountSecurityState,
)
from app.registration_api import get_db, get_settings
from app.otp_mailer import OtpMailError
from app.password_security import verify_password, verify_security_answer


@compiles(INET, "sqlite")
def sqlite_inet(element, compiler, **kwargs):
    return "VARCHAR(45)"


@compiles(JSONB, "sqlite")
def sqlite_jsonb(element, compiler, **kwargs):
    return "JSON"


@compiles(BigInteger, "sqlite")
def sqlite_bigint(element, compiler, **kwargs):
    return "INTEGER"


@compiles(CheckConstraint, "sqlite")
def sqlite_only_checks(element, compiler, **kwargs):
    # Demo settings use portable CHECKs; do not suppress their enforcement.
    if element.table.name == "security_demo_config":
        return compiler.visit_check_constraint(element, **kwargs)
    # PostgreSQL regex CHECK uses '~', which SQLite can't parse.
    return "CHECK (1 = 1)"


def registration_data(**overrides):
    data = {
        "first_name": "Juan", "family_name": "Reyes", "birthdate": "2000-04-12",
        "email": "juan@example.com", "username": "juan123",
        "password": "ValidPassword123!", "password_confirmation": "ValidPassword123!",
        "security_questions": [
            {"question_number": 1, "answer": "Bantay"},
            {"question_number": 2, "answer": "James"},
            {"question_number": 3, "answer": "Teacher"},
        ],
        "privacy_consent": True,
        "captcha_token": "fake-captcha-response", "website": "",
    }
    data.update(overrides)
    return data


@pytest.fixture
def context(monkeypatch):
    import app.registration_api as api
    import app.otp_security as otp_module
    original_aware = otp_module._aware
    # SQLite loses timezone offsets; PostgreSQL preserves them in production.
    def sqlite_aware(value):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return original_aware(value)
    monkeypatch.setattr(otp_module, "_aware", sqlite_aware)

    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        cursor = connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

    # Translate the one PostgreSQL JSONB default for the disposable SQLite DB.
    old_default = ActivityLog.__table__.c.details.server_default
    ActivityLog.__table__.c.details.server_default = DefaultClause(text("'{}'"))
    Base.metadata.create_all(engine, tables=[User.__table__, AuthenticationAnswer.__table__,
        OtpChallenge.__table__, AccountSecurityState.__table__, PasswordHistory.__table__,
        ActivityLog.__table__])
    delivered = []
    async def pass_captcha(token, **kwargs):
        assert kwargs["expected_action"] in {"registration", "registration_resend"}
        return bool(token)
    def fake_send(recipient, purpose, code, expires):
        delivered.append((recipient, purpose, code, expires))

    monkeypatch.setattr(api, "verify_captcha", pass_captcha)
    monkeypatch.setattr(api, "send_otp_email", fake_send)
    settings = Settings(_env_file=None, otp_hmac_key="a"*64, db_password="unit-test",
                        captcha_provider="turnstile", turnstile_secret_key="unit-test", turnstile_allowed_hostnames="localhost")

    def override_db():
        with Session(engine, expire_on_commit=False) as session:
            yield session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_settings] = lambda: settings
    with TestClient(app) as client:
        yield client, engine, delivered, monkeypatch, api
    app.dependency_overrides.clear()
    ActivityLog.__table__.c.details.server_default = old_default
    engine.dispose()


def csrf_headers(client):
    response = client.get("/api/auth/csrf")
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


def count_rows(engine, model):
    with Session(engine) as db:
        return len(db.scalars(select(model)).all())


def test_register_issues_otp_atomically_without_plaintext_secrets(context):
    client, engine, delivered, _, _ = context
    headers = csrf_headers(client)
    response = client.post("/api/auth/register", json=registration_data(), headers=headers)
    assert response.status_code == 201, response.text
    body = response.json()
    assert "challenge_id" in body and "otp" not in body
    assert len(delivered) == 1 and delivered[0][1] == "registration"
    with Session(engine) as db:
        user = db.scalar(select(User).where(User.username == "juan123"))
        assert user is not None and user.verified_at is None and user.role == "user"
        assert verify_password(user.password_hash, "ValidPassword123!")
        assert user.password_hash != "ValidPassword123!"
        assert count_rows(engine, PasswordHistory) == 1
        answers = db.scalars(select(AuthenticationAnswer)).all()
        assert len(answers) == 3 and verify_security_answer(answers[0].answer_hash, "bantay")
        challenges = db.scalars(select(OtpChallenge)).all()
        assert len(challenges) == 1 and challenges[0].code_digest != delivered[0][2]
        kinds = set(db.scalars(select(ActivityLog.event_type)).all())
        assert {"REGISTERED", "OTP_SENT"}.issubset(kinds)


def test_verify_otp_and_prevent_replay(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    creation = client.post("/api/auth/register", json=registration_data(), headers=hdr)
    assert creation.status_code == 201, creation.text
    challenge_id = creation.json()["challenge_id"]
    payload = {"challenge_id": challenge_id,
               "otp": delivered[0][2]}
    checked = client.post("/api/auth/verify-registration", json=payload, headers=hdr)
    assert checked.status_code == 200, checked.text
    assert client.post("/api/auth/verify-registration", json=payload, headers=hdr).status_code == 400
    with Session(engine) as db:
        assert db.scalar(select(User).where(User.username == "juan123")).verified_at is not None
        assert "ACCOUNT_VERIFIED" in db.scalars(select(ActivityLog.event_type)).all()


def test_wrong_otp_three_times_invalidates_correct_code(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    created = client.post("/api/auth/register", json=registration_data(), headers=hdr)
    assert created.status_code == 201, created.text
    base = {"challenge_id": created.json()["challenge_id"]}
    wrong_code = "000000" if delivered[0][2] != "000000" else "111111"
    for _ in range(3):
        assert client.post("/api/auth/verify-registration", json={**base, "otp": wrong_code}, headers=hdr).status_code == 400
    assert client.post("/api/auth/verify-registration", json={**base, "otp": delivered[0][2]}, headers=hdr).status_code == 400
    with Session(engine) as db:
        assert db.scalar(select(User).where(User.username == "juan123")).verified_at is None
        challenge = db.get(OtpChallenge, uuid.UUID(base["challenge_id"]))
        assert challenge.failed_attempts == 3 and challenge.superseded_at is not None


def test_expired_code_does_not_verify(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    created = client.post("/api/auth/register", json=registration_data(), headers=hdr)
    assert created.status_code == 201, created.text
    with Session(engine) as db:
        with db.begin():
            challenge = db.get(OtpChallenge, uuid.UUID(created.json()["challenge_id"]))
            challenge.expires_at = datetime.now(timezone.utc)-timedelta(seconds=1)
    resp = client.post("/api/auth/verify-registration", headers=hdr,
                       json={"challenge_id": created.json()["challenge_id"],
                             "otp": delivered[0][2]})
    assert resp.status_code == 400


def test_resend_respects_cooldown_then_supersedes_old_code(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    first = client.post("/api/auth/register", json=registration_data(), headers=hdr)
    assert first.status_code == 201, first.text
    payload = {"challenge_id": first.json()["challenge_id"],
               "captcha_token": "fake-captcha-response"}
    assert client.post("/api/auth/resend-registration-otp", json=payload, headers=hdr).status_code == 429
    with Session(engine) as db:
        with db.begin():
            challenge = db.get(OtpChallenge, uuid.UUID(first.json()["challenge_id"]))
            challenge.created_at = datetime.now(timezone.utc)-timedelta(seconds=70)
    second = client.post("/api/auth/resend-registration-otp", json=payload, headers=hdr)
    assert second.status_code == 200, second.text
    assert second.json()["challenge_id"] != first.json()["challenge_id"]
    assert len(delivered) == 2
    assert client.post("/api/auth/verify-registration", headers=hdr,
                       json={"challenge_id": first.json()["challenge_id"],
                             "otp": delivered[0][2]}).status_code == 400
    assert client.post("/api/auth/verify-registration", headers=hdr,
                       json={"challenge_id": second.json()["challenge_id"],
                             "otp": delivered[1][2]}).status_code == 200


def test_smtp_failure_rolls_back_account(context):
    client, engine, delivered, monkeypatch, api = context
    def fail_email(*args):
        raise OtpMailError("SMTP failed")
    monkeypatch.setattr(api, "send_otp_email", fail_email)
    result = client.post("/api/auth/register", json=registration_data(), headers=csrf_headers(client))
    assert result.status_code == 503, result.text
    for model in (User, AccountSecurityState, PasswordHistory, AuthenticationAnswer, OtpChallenge, ActivityLog):
        assert count_rows(engine, model) == 0


def test_duplicate_registration_rejected(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    assert client.post("/api/auth/register", json=registration_data(), headers=hdr).status_code == 201
    for override, field in (
        ({"username": "JUAN123", "email": "jose@example.com"}, "username"),
        ({"username": "jose567", "email": "JUAN@EXAMPLE.COM"}, "email"),
    ):
        resp = client.post("/api/auth/register", json=registration_data(**override), headers=hdr)
        assert resp.status_code == 409, resp.text
        assert resp.json()["detail"]["field"] == field
    assert count_rows(engine, User) == 1


def test_registration_contract_excludes_id_and_address(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    with_extra = registration_data(id_number="2026-0147", street="Purok 2")
    resp = client.post("/api/auth/register", json=with_extra, headers=hdr)
    assert resp.status_code == 422
    assert count_rows(engine, User) == 0

def test_captcha_failure_is_logged(context):
    client, engine, delivered, monkeypatch, api = context
    async def fail_captcha(*args, **kwargs): return False
    monkeypatch.setattr(api, "verify_captcha", fail_captcha)
    result = client.post("/api/auth/register", json=registration_data(), headers=csrf_headers(client))
    assert result.status_code == 400
    assert count_rows(engine, User) == 0
    with Session(engine) as db:
        assert "CAPTCHA_FAILED" in db.scalars(select(ActivityLog.event_type)).all()


def test_honeypot_rejects_silently_without_google(context):
    client, engine, delivered, monkeypatch, api = context
    async def should_not_call(*args, **kwargs): raise AssertionError("Google must not be called")
    monkeypatch.setattr(api, "verify_captcha", should_not_call)
    response = client.post("/api/auth/register", json=registration_data(website="spam"),
                           headers=csrf_headers(client))
    assert response.status_code == 202
    assert count_rows(engine, User) == 0 and not delivered


def test_csrf_missing_is_refused_and_logged(context):
    client, engine, delivered, _, _ = context
    response = client.post("/api/auth/register", json=registration_data())
    assert response.status_code == 403
    with Session(engine) as db:
        assert "CSRF_REJECTED" in db.scalars(select(ActivityLog.event_type)).all()


def test_validation_does_not_echo_password_or_otp(context):
    client, engine, delivered, _, _ = context
    secret = "ThisIsAVerySecretPasswordDontEchoIt123!"
    payload = registration_data(password=secret, password_confirmation="Mismatch123!")
    response = client.post("/api/auth/register", json=payload, headers=csrf_headers(client))
    assert response.status_code == 422
    assert secret not in response.text and "Mismatch123!" not in response.text
    verification = client.post("/api/auth/verify-registration", headers=csrf_headers(client),
                               json={"challenge_id": "not-uuid", "otp": "123456"})
    assert verification.status_code == 422
    assert '"input"' not in verification.text


def test_invalid_or_expired_csrf_rejected(context, monkeypatch):
    import app.csrf as csrf_module
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    assert client.post("/api/auth/register", json=registration_data(),
                       headers={"X-CSRF-Token": hdr["X-CSRF-Token"]+"bad"}).status_code == 403
    issued_at = float(hdr["X-CSRF-Token"].split(".", 1)[0])
    monkeypatch.setattr(csrf_module.time, "time", lambda: issued_at + 3601)
    assert client.post("/api/auth/register", json=registration_data(), headers=hdr).status_code == 403
    assert count_rows(engine, User) == 0


def test_auth_responses_not_cached(context):
    client, engine, delivered, _, _ = context
    assert client.get("/api/auth/csrf").headers["cache-control"] == "no-store"
    result = client.post("/api/auth/register", json=registration_data(), headers=csrf_headers(client))
    assert result.headers["cache-control"] == "no-store"


def test_missing_captcha_token_fails_and_is_logged(context):
    client, engine, delivered, _, _ = context
    data = registration_data()
    del data["captcha_token"]
    response = client.post("/api/auth/register", json=data, headers=csrf_headers(client))
    assert response.status_code == 400
    assert count_rows(engine, User) == 0
    with Session(engine) as db:
        assert db.scalars(select(ActivityLog.event_type)).all() == ["CAPTCHA_FAILED"]


def test_expired_otp_can_be_resubmitted_with_new_captcha(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    first = client.post("/api/auth/register", json=registration_data(), headers=hdr)
    assert first.status_code == 201, first.text
    with Session(engine) as db:
        with db.begin():
            challenge = db.get(OtpChallenge, uuid.UUID(first.json()["challenge_id"]))
            challenge.created_at = datetime.now(timezone.utc) - timedelta(minutes=6)
            challenge.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    result = client.post("/api/auth/resend-registration-otp", json={
        "challenge_id": first.json()["challenge_id"],
        "captcha_token": "fake-captcha-response"}, headers=hdr)
    assert result.status_code == 200, result.text
    assert len(delivered) == 2

def test_verify_unknown_challenge_is_rejected_and_logged(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    response = client.post("/api/auth/verify-registration", headers=hdr,
                           json={"challenge_id": str(uuid.uuid4()), "otp": "123456"})
    assert response.status_code == 400
    assert not delivered
    with Session(engine) as db:
        assert "OTP_FAILED" in db.scalars(select(ActivityLog.event_type)).all()


def test_resend_unknown_challenge_is_rejected_without_email(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    response = client.post("/api/auth/resend-registration-otp", headers=hdr,
                           json={"challenge_id": str(uuid.uuid4()),
                                 "captcha_token": "fake-captcha-response"})
    assert response.status_code == 400
    assert not delivered


def test_registration_response_never_exposes_account_identifier(context):
    client, engine, delivered, _, _ = context
    resp = client.post("/api/auth/register", json=registration_data(),
                       headers=csrf_headers(client))
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert "id_number" not in body and "user_id" not in body and "account_id" not in body
    assert uuid.UUID(body["challenge_id"])
    with Session(engine) as db:
        user = db.scalar(select(User).where(User.email == "juan@example.com"))
        assert isinstance(user.id, uuid.UUID)
        challenge = db.get(OtpChallenge, uuid.UUID(body["challenge_id"]))
        assert challenge.user_id == user.id


def test_privacy_consent_and_auth_questions_still_required(context):
    client, engine, delivered, _, _ = context
    hdr = csrf_headers(client)
    for changes in (
        {"privacy_consent": False},
        {"security_questions": [
            {"question_number": 1, "answer": "Bantay"},
            {"question_number": 1, "answer": "Teacher"},
            {"question_number": 3, "answer": "James"},
        ]},
    ):
        response = client.post("/api/auth/register",
                               json=registration_data(**changes), headers=hdr)
        assert response.status_code == 422
    assert count_rows(engine, User) == 0


def test_openapi_contract_requires_no_id_number_or_address():
    from app.main import app
    schemas = app.openapi()["components"]["schemas"]
    registration = schemas["RegistrationRequest"]
    assert "id_number" not in registration["properties"]
    for old in ("street", "barangay", "municipality_city",
                "province", "country", "zip_code"):
        assert old not in registration["properties"]
    assert {"first_name", "family_name", "birthdate", "username",
            "email", "password", "password_confirmation",
            "security_questions", "privacy_consent"}.issubset(registration["required"])
    assert set(schemas["RegistrationVerifyRequest"]["required"]) == {"challenge_id", "otp"}
    assert "id_number" not in schemas["RegistrationResendRequest"]["properties"]



def test_openapi_documents_success_and_error_responses():
    spec = app.openapi()
    expected = {
        "/api/auth/csrf": ("get", {"200": "CsrfResponse"}),
        "/api/auth/register": ("post", {"201": "RegistrationCreatedResponse", "202": "MessageResponse", "400": "AuthErrorResponse", "403": "AuthErrorResponse", "409": "DuplicateRegistrationResponse", "422": "SafeValidationResponse", "429": "AuthErrorResponse", "500": "AuthErrorResponse", "503": "AuthErrorResponse"}),
        "/api/auth/verify-registration": ("post", {"200": "MessageResponse", "400": "AuthErrorResponse", "403": "AuthErrorResponse", "422": "SafeValidationResponse", "503": "AuthErrorResponse"}),
        "/api/auth/resend-registration-otp": ("post", {"200": "RegistrationResentResponse", "400": "AuthErrorResponse", "403": "AuthErrorResponse", "422": "SafeValidationResponse", "429": "AuthErrorResponse", "503": "AuthErrorResponse"}),
    }
    for path, (method, codes) in expected.items():
        responses = spec["paths"][path][method]["responses"]
        for code, model in codes.items():
            assert responses[code]["content"]["application/json"]["schema"]["$ref"] == f"#/components/schemas/{model}"
    assert "Set-Cookie" in spec["paths"]["/api/auth/csrf"]["get"]["responses"]["200"]["headers"]
    assert "Retry-After" in spec["paths"]["/api/auth/resend-registration-otp"]["post"]["responses"]["429"]["headers"]
    schemas = spec["components"]["schemas"]
    assert set(schemas["RegistrationCreatedResponse"]["required"]) == {"message", "challenge_id", "expires_at", "next_resend_at"}
    assert set(schemas["RegistrationResentResponse"]["required"]) == {"message", "challenge_id", "expires_at", "next_resend_at", "resends_remaining_in_window"}
    assert set(schemas["SafeValidationIssue"]["properties"]) == {"loc", "msg", "type"}


def test_documented_success_responses_match_runtime(context):
    from app.registration_responses import CsrfResponse, RegistrationCreatedResponse, MessageResponse
    client, _, delivered, _, _ = context
    csrf = client.get("/api/auth/csrf")
    token = CsrfResponse.model_validate(csrf.json())
    assert set(csrf.json()) == set(CsrfResponse.model_fields)
    headers = {"X-CSRF-Token": token.csrf_token}
    assert "HttpOnly" in csrf.headers["set-cookie"]
    created = client.post("/api/auth/register", json=registration_data(), headers=headers)
    assert created.status_code == 201
    challenge = RegistrationCreatedResponse.model_validate(created.json())
    assert set(created.json()) == set(RegistrationCreatedResponse.model_fields)
    assert challenge.expires_at - challenge.next_resend_at == timedelta(minutes=4)
    verified = client.post("/api/auth/verify-registration", json={"challenge_id": str(challenge.challenge_id), "otp": delivered[0][2]}, headers=headers)
    assert verified.status_code == 200
    MessageResponse.model_validate(verified.json())
    assert set(verified.json()) == set(MessageResponse.model_fields)


def test_documented_resend_response_and_retry_header(context):
    from app.registration_responses import AuthErrorResponse, RegistrationResentResponse
    client, engine, _, _, _ = context
    headers = csrf_headers(client)
    first = client.post("/api/auth/register", json=registration_data(), headers=headers)
    assert first.status_code == 201
    payload = {"challenge_id": first.json()["challenge_id"], "captcha_token": "test-token"}
    too_soon = client.post("/api/auth/resend-registration-otp", json=payload, headers=headers)
    assert too_soon.status_code == 429
    AuthErrorResponse.model_validate(too_soon.json())
    assert 1 <= int(too_soon.headers["retry-after"]) <= 60
    with Session(engine) as db:
        with db.begin():
            db.get(OtpChallenge, uuid.UUID(payload["challenge_id"])).created_at = datetime.now(timezone.utc) - timedelta(seconds=70)
    resent = client.post("/api/auth/resend-registration-otp", json=payload, headers=headers)
    assert resent.status_code == 200
    result = RegistrationResentResponse.model_validate(resent.json())
    assert set(resent.json()) == set(RegistrationResentResponse.model_fields)
    assert str(result.challenge_id) != payload["challenge_id"]
    assert result.resends_remaining_in_window == 2


def test_documented_error_responses_match_runtime(context):
    from app.registration_responses import AuthErrorResponse, DuplicateRegistrationResponse, SafeValidationResponse
    client, _, _, _, _ = context
    missing = client.post("/api/auth/register", json=registration_data())
    assert missing.status_code == 403
    AuthErrorResponse.model_validate(missing.json())
    hdr = csrf_headers(client)
    invalid = client.post("/api/auth/register", json=registration_data(privacy_consent=False), headers=hdr)
    assert invalid.status_code == 422
    SafeValidationResponse.model_validate(invalid.json())
    assert all(set(issue) == {"loc", "msg", "type"} for issue in invalid.json()["detail"])
    assert client.post("/api/auth/register", json=registration_data(), headers=hdr).status_code == 201
    duplicate = client.post("/api/auth/register", json=registration_data(), headers=hdr)
    assert duplicate.status_code == 409
    DuplicateRegistrationResponse.model_validate(duplicate.json())
    DuplicateRegistrationResponse.model_validate({"detail": "One or more registration identifiers are already registered."})


def test_documented_generic_acknowledgement_has_no_challenge(context):
    from app.registration_responses import MessageResponse
    client, engine, delivered, _, _ = context
    result = client.post("/api/auth/register", json=registration_data(website="spam"), headers=csrf_headers(client))
    assert result.status_code == 202
    MessageResponse.model_validate(result.json())
    assert set(result.json()) == set(MessageResponse.model_fields)
    assert count_rows(engine, User) == 0 and not delivered


@pytest.mark.parametrize(("sqlstate", "constraint", "expected"), [
    ("23503", "fk_account_security_states_user_id_users", 500),
    ("23505", "ux_users_username_ci", 409),
    ("23505", "ux_users_email_ci", 409),
    ("23505", "uq_answer_user_question", 500),
])
def test_integrity_failure_classification_and_safe_logging(context, caplog, sqlstate, constraint, expected):
    import logging
    from types import SimpleNamespace
    from sqlalchemy.exc import IntegrityError
    client, engine, delivered, monkeypatch, api = context
    marker = "synthetic-sensitive-value"
    class DriverError(Exception):
        pass
    original = DriverError(marker)
    original.sqlstate = sqlstate
    original.diag = SimpleNamespace(constraint_name=constraint, schema_name="public",
                                    table_name="users" if expected == 409 else "account_security_states",
                                    column_name=None, message_detail=marker)

    def fail_otp(*args, **kwargs):
        raise IntegrityError("synthetic SQL", {"sensitive": marker}, original)
    monkeypatch.setattr(api, "issue_otp", fail_otp)
    with caplog.at_level(logging.WARNING, logger="uvicorn.error"):
        response = client.post("/api/auth/register", json=registration_data(), headers=csrf_headers(client))
    assert response.status_code == expected
    assert marker not in caplog.text and marker not in response.text
    assert "synthetic SQL" not in caplog.text and constraint not in response.text
    assert f"sqlstate={sqlstate} constraint={constraint}" in caplog.text
    for model in (User, AccountSecurityState, PasswordHistory, AuthenticationAnswer, OtpChallenge, ActivityLog):
        assert count_rows(engine, model) == 0
    assert not delivered


def test_registration_fixture_enforces_foreign_keys(context):
    _, engine, _, _, _ = context
    with engine.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
