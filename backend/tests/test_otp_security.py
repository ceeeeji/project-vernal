"""Phase 2C policy/unit tests; real PostgreSQL and SMTP integration are separate."""
from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.models import ActivityLog, OtpChallenge
from app.otp_security import (
    OtpIssueError, OtpVerificationStatus, enforce_send_limits,
    generate_otp, is_valid_otp_format, issue_otp, otp_digest, verify_otp,
)

KEY = "ac" * 32
BASE = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)
USER_ID = "2026-0001"


def sent(minutes=0, *, resend=False, seconds=0):
    return SimpleNamespace(created_at=BASE - timedelta(minutes=minutes, seconds=seconds),
                           is_resend=resend)


class Result:
    def __init__(self, value):
        self.value = value

    def scalar_one_or_none(self):
        return self.value

    def scalars(self):
        return self

    def all(self):
        return self.value


class FakeDB:
    def __init__(self, *results):
        self.results = iter(results)
        self.added = []

    @contextmanager
    def begin(self):
        yield

    def execute(self, query):
        return Result(next(self.results))

    def add(self, item):
        self.added.append(item)


def user(*, verified=False):
    return SimpleNamespace(id_number=USER_ID, email="owner@example.com",
                           verified_at=BASE if verified else None)


def challenge(code, *, age_seconds=0, purpose="registration"):
    cid = uuid.uuid4()
    return SimpleNamespace(
        id=cid, user_id=USER_ID, purpose=purpose,
        code_digest=otp_digest(
            code=code, challenge_id=cid, user_id=USER_ID,
            purpose=purpose, secret_hex=KEY,
        ),
        failed_attempts=0, created_at=BASE - timedelta(seconds=age_seconds),
        expires_at=BASE + timedelta(minutes=5) - timedelta(seconds=age_seconds),
        consumed_at=None, superseded_at=None, is_resend=False,
    )


def test_generator_is_exactly_six_ascii_digits(monkeypatch):
    monkeypatch.setattr("app.otp_security.secrets.randbelow", lambda n: 7)
    assert generate_otp() == "000007"
    assert is_valid_otp_format(generate_otp())


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "123 56", "１２３４５６", "123456\n", None])
def test_rejects_malformed_code(bad):
    assert not is_valid_otp_format(bad)


def test_digest_bound_to_challenge_account_purpose_and_secret():
    c1, c2 = uuid.uuid4(), uuid.uuid4()
    basic = dict(code="123456", challenge_id=c1, user_id=USER_ID,
                 purpose="registration", secret_hex=KEY)
    first = otp_digest(**basic)
    assert len(first) == 64
    assert first == otp_digest(**basic)
    assert first != otp_digest(**{**basic, "challenge_id": c2})
    assert first != otp_digest(**{**basic, "purpose": "login"})
    assert first != otp_digest(**{**basic, "user_id": "2026-0002"})
    assert first != otp_digest(**{**basic, "secret_hex": "bb" * 32})
    assert "123456" not in first


@pytest.mark.parametrize("bad", ["", "ab", "not-hex", "01" * 31])
def test_rejects_weak_or_invalid_hmac_key(bad):
    with pytest.raises(ValueError, match="OTP_HMAC_KEY"):
        otp_digest(code="111111", challenge_id=uuid.uuid4(),
                   user_id=USER_ID, purpose="login", secret_hex=bad)


def test_enforces_60_second_cooldown_globally():
    with pytest.raises(OtpIssueError) as ex:
        enforce_send_limits([sent(seconds=59)], now=BASE)
    assert ex.value.reason == "cooldown"
    assert ex.value.retry_after_seconds == 1
    enforce_send_limits([sent(seconds=60)], now=BASE)


def test_allows_three_resends_but_not_four_and_total_four():
    history = [sent(minutes=14, resend=False),
               sent(minutes=10, resend=True),
               sent(minutes=7, resend=True),
               sent(minutes=2, resend=True)]
    with pytest.raises(OtpIssueError) as ex:
        enforce_send_limits(history, now=BASE)
    assert ex.value.reason == "rate_limited"
    enforce_send_limits([sent(minutes=16, resend=True)], now=BASE)


def test_issues_hmac_digest_never_plaintext_and_logs_only_metadata(monkeypatch):
    monkeypatch.setattr("app.otp_security.generate_otp", lambda: "012345")
    account = user()
    db = FakeDB(account, [], [])
    delivered = []
    result = issue_otp(db, user_id=USER_ID, purpose="registration", secret_hex=KEY,
                       deliver=lambda *args: delivered.append(args), now=BASE)
    assert delivered == [("owner@example.com", "registration", "012345", BASE + timedelta(minutes=5))]
    saved = next(x for x in db.added if isinstance(x, OtpChallenge))
    assert saved.id == result.challenge_id
    assert saved.code_digest != "012345"
    assert len(saved.code_digest) == 64
    assert saved.expires_at == result.expires_at
    assert saved.is_resend is False
    assert result.resends_remaining_in_window == 3
    assert not hasattr(result, "code")
    log = next(x for x in db.added if isinstance(x, ActivityLog))
    assert log.event_type == "OTP_SENT"
    assert "012345" not in str(log.details)


def test_cannot_issue_login_code_to_unverified_account():
    db = FakeDB(user(verified=False))
    with pytest.raises(OtpIssueError) as ex:
        issue_otp(db, user_id=USER_ID, purpose="login", secret_hex=KEY,
                  deliver=lambda *_: None, now=BASE)
    assert ex.value.reason == "unavailable"


def test_resend_requires_active_previous_code():
    db = FakeDB(user(), [])
    with pytest.raises(OtpIssueError, match="unavailable"):
        issue_otp(db, user_id=USER_ID, purpose="registration", secret_hex=KEY,
                  deliver=lambda *_: None, now=BASE, require_resend=True)


def test_new_send_supersedes_previous_and_marks_resend(monkeypatch):
    old = challenge("111111", age_seconds=61)
    db = FakeDB(user(), [old], [old])
    monkeypatch.setattr("app.otp_security.generate_otp", lambda: "222222")
    result = issue_otp(db, user_id=USER_ID, purpose="registration", secret_hex=KEY,
                       deliver=lambda *_: None, now=BASE, require_resend=True)
    assert old.superseded_at == BASE
    fresh = next(x for x in db.added if isinstance(x, OtpChallenge))
    assert fresh.is_resend
    assert result.resends_remaining_in_window == 2
    assert fresh.code_digest != old.code_digest


def test_failed_delivery_does_not_mutate_existing_code(monkeypatch):
    old = challenge("111111", age_seconds=61)
    db = FakeDB(user(), [old])
    def fail(*_):
        raise RuntimeError("SMTP refused")
    with pytest.raises(RuntimeError):
        issue_otp(db, user_id=USER_ID, purpose="registration", secret_hex=KEY,
                  deliver=fail, now=BASE)
    assert old.superseded_at is None
    assert db.added == []


def test_correct_registration_code_single_use_and_activates_account():
    account = user()
    entry = challenge("123456")
    first = FakeDB(account, entry)
    result = verify_otp(first, user_id=USER_ID, purpose="registration",
                        challenge_id=entry.id, code="123456", secret_hex=KEY, now=BASE)
    assert result is OtpVerificationStatus.VERIFIED
    assert entry.consumed_at == BASE
    assert account.verified_at == BASE
    assert any(isinstance(x, ActivityLog) and x.event_type == "ACCOUNT_VERIFIED"
               for x in first.added)
    second = FakeDB(account, entry)
    assert verify_otp(second, user_id=USER_ID, purpose="registration",
                      challenge_id=entry.id, code="123456", secret_hex=KEY,
                      now=BASE) is OtpVerificationStatus.UNAVAILABLE


def test_three_incorrect_attempts_cancel_even_if_correct_later():
    entry = challenge("123456")
    for attempt in range(3):
        db = FakeDB(user(), entry)
        assert verify_otp(db, user_id=USER_ID, purpose="registration",
                          challenge_id=entry.id, code="000000", secret_hex=KEY,
                          now=BASE) is OtpVerificationStatus.INVALID
        assert entry.failed_attempts == attempt + 1
        assert any(x.event_type == "OTP_FAILED" for x in db.added)
    assert entry.superseded_at == BASE
    assert verify_otp(FakeDB(user(), entry), user_id=USER_ID, purpose="registration",
                      challenge_id=entry.id, code="123456", secret_hex=KEY,
                      now=BASE) is OtpVerificationStatus.UNAVAILABLE


def test_malformed_input_counts_as_wrong_attempt():
    entry = challenge("123456")
    verify_otp(FakeDB(user(), entry), user_id=USER_ID, purpose="registration",
               challenge_id=entry.id, code="hello", secret_hex=KEY, now=BASE)
    assert entry.failed_attempts == 1


def test_code_expires_after_exactly_five_minutes():
    entry = challenge("123456", age_seconds=300)
    result = verify_otp(FakeDB(user(), entry), user_id=USER_ID,
                        purpose="registration", challenge_id=entry.id,
                        code="123456", secret_hex=KEY, now=BASE)
    assert result is OtpVerificationStatus.EXPIRED
    assert entry.superseded_at == BASE


def test_wrong_purpose_does_not_allow_verification():
    entry = challenge("123456")
    result = verify_otp(FakeDB(user(verified=True), None),
                        user_id=USER_ID, purpose="login", challenge_id=entry.id,
                        code="123456", secret_hex=KEY, now=BASE)
    assert result is OtpVerificationStatus.UNAVAILABLE
