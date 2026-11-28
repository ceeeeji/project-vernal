"""Verify formatting and encrypted SMTP usage without contacting real email."""
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from pydantic import SecretStr

from app.config import Settings
from app.otp_mailer import OtpMailError, build_otp_message, send_otp_email

EXPIRY = datetime(2026, 11, 17, 12, 5, tzinfo=timezone.utc)


def test_email_contains_purpose_code_expiry_and_warning():
    msg = build_otp_message(
        "test@example.com", "registration", "123456", EXPIRY,
        "vernal@example.com",
    )
    body = msg.get_body(preferencelist=("plain",)).get_content()
    assert "123456" in body
    assert "2026-11-17 08:05:00 PM" in body
    assert "Philippine time" in body
    assert "If you did not request this code" in body
    assert msg["Subject"] == "Vernal — Verify your account"
    assert "password" not in body.lower().replace("changing your password", "")


def test_email_subjects_differ_by_purpose():
    subjects = [build_otp_message("user@example.com", p, "000000", EXPIRY,
                                  "sender@example.com")["Subject"]
                for p in ("registration", "login", "password_reset", "password_change")]
    assert len(set(subjects)) == 4


def test_header_injection_is_rejected():
    with pytest.raises(OtpMailError):
        build_otp_message("a@example.com\nBcc: other@example.com", "login",
                          "123456", EXPIRY, "sender@example.com")


def test_smtp_requires_configuration():
    config = Settings(_env_file=None, smtp_username="", smtp_password=None)
    with pytest.raises(OtpMailError, match="not configured"):
        send_otp_email("u@example.com", "registration", "123456",
                       EXPIRY, settings=config)


def test_smtp_refuses_plain_connection():
    config = Settings(_env_file=None, smtp_security="none")
    with pytest.raises(OtpMailError, match="Encrypted SMTP"):
        send_otp_email("u@example.com", "login", "123456",
                       EXPIRY, settings=config)


def test_smtp_starttls_before_authenticating():
    cfg = Settings(
        _env_file=None, smtp_username="sender@gmail.com",
        smtp_password=SecretStr("fake-not-real"), smtp_from_address="sender@gmail.com",
        smtp_host="smtp.gmail.com", smtp_port=587, smtp_security="starttls",
    )
    with patch("app.otp_mailer.smtplib.SMTP") as factory:
        send_otp_email("recipient@example.com", "login", "012345", EXPIRY, settings=cfg)
    smtp = factory.return_value.__enter__.return_value
    smtp.starttls.assert_called_once()
    smtp.login.assert_called_once_with("sender@gmail.com", "fake-not-real")
    smtp.send_message.assert_called_once()
    names = [call[0] for call in smtp.method_calls]
    assert names.index("starttls") < names.index("login") < names.index("send_message")


def test_ssl_mode_uses_smtp_ssl():
    cfg = Settings(
        _env_file=None, smtp_username="sender@gmail.com",
        smtp_password=SecretStr("fake"), smtp_from_address="sender@gmail.com",
        smtp_host="smtp.gmail.com", smtp_port=465, smtp_security="ssl",
    )
    with patch("app.otp_mailer.smtplib.SMTP_SSL") as factory:
        send_otp_email("recipient@example.com", "password_reset",
                       "012345", EXPIRY, settings=cfg)
    smtp = factory.return_value.__enter__.return_value
    smtp.login.assert_called_once()
    smtp.send_message.assert_called_once()


@pytest.mark.parametrize("purpose", ["registration", "login", "password_reset", "password_change"])
def test_branded_otp_has_matching_plain_and_html_parts(purpose):
    from email import policy
    from email.parser import BytesParser

    msg = build_otp_message("user@example.com", purpose, "012345", EXPIRY, "sender@example.com")
    parsed = BytesParser(policy=policy.default).parsebytes(msg.as_bytes())
    assert parsed.get_content_type() == "multipart/alternative"
    assert [part.get_content_type() for part in parsed.iter_parts()] == ["text/plain", "text/html"]
    plain = parsed.get_body(preferencelist=("plain",)).get_content()
    html = parsed.get_body(preferencelist=("html",)).get_content()
    for body in (plain, html):
        assert "012345" in body
        assert "2026-11-17 08:05:00 PM" in body
        assert "Philippine time" in body
        assert "Never share this code" in body
    assert "Geist" in html and "#83e4ca" in html and "#101e29" in html
    assert "https://" not in html and "http://" not in html
    assert "<script" not in html and "<img" not in html
    assert "012345" not in parsed["Subject"]


def test_html_escapes_code_text():
    msg = build_otp_message("user@example.com", "login", "<b>&", EXPIRY, "sender@example.com")
    html = msg.get_body(preferencelist=("html",)).get_content()
    assert "&lt;b&gt;&amp;" in html
