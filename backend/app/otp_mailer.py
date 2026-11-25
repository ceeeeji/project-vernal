"""SMTP OTP delivery. No email or OTP codes are printed or logged."""
from __future__ import annotations

import smtplib
import ssl
from datetime import datetime
from email.message import EmailMessage
from zoneinfo import ZoneInfo

from email_validator import EmailNotValidError, validate_email

from app.config import Settings

_SUBJECTS = {
    "registration": "Vernal — Verify your account",
    "login": "Vernal — Your log-in code",
    "password_reset": "Vernal — Password reset code",
}


class OtpMailError(RuntimeError):
    """Safe to handle generically by an API route, without revealing SMTP internals."""


def build_otp_message(
    recipient: str,
    purpose: str,
    code: str,
    expires_at: datetime,
    sender: str,
) -> EmailMessage:
    if purpose not in _SUBJECTS:
        raise ValueError("Unsupported OTP purpose")
    try:
        recipient = validate_email(recipient, check_deliverability=False).normalized
        sender = validate_email(sender, check_deliverability=False).normalized
    except EmailNotValidError as exc:
        raise OtpMailError("Email configuration or recipient is invalid") from exc
    if expires_at.tzinfo is None:
        raise ValueError("OTP expiry must be timezone aware")
    local_expiry = expires_at.astimezone(ZoneInfo("Asia/Manila"))
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = _SUBJECTS[purpose]
    msg.set_content(
        f"Vernal — {_SUBJECTS[purpose].split(' — ', 1)[-1]}\n\n"
        f"Your one-time verification code is: {code}\n"
        f"This code expires at {local_expiry:%Y-%m-%d %I:%M %p} Philippine time "
        "(5 minutes after issue).\n\n"
        "If you did not request this code, ignore this email and consider "
        "changing your password.\n"
    )
    return msg


def send_otp_email(
    recipient: str,
    purpose: str,
    code: str,
    expires_at: datetime,
    *,
    settings: Settings | None = None,
) -> None:
    cfg = settings or Settings()
    if cfg.smtp_security not in ("starttls", "ssl"):
        raise OtpMailError("Encrypted SMTP is required")
    if (not cfg.smtp_username or cfg.smtp_password is None
            or not cfg.smtp_password.get_secret_value() or not cfg.smtp_from_address):
        raise OtpMailError("SMTP is not configured")
    message = build_otp_message(
        recipient=recipient, purpose=purpose, code=code,
        expires_at=expires_at, sender=cfg.smtp_from_address,
    )
    try:
        if cfg.smtp_security == "ssl":
            with smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port,
                                  timeout=10, context=ssl.create_default_context()) as smtp:
                smtp.login(cfg.smtp_username, cfg.smtp_password.get_secret_value())
                smtp.send_message(message)
        else:
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
                smtp.login(cfg.smtp_username, cfg.smtp_password.get_secret_value())
                smtp.send_message(message)
    except (smtplib.SMTPException, OSError) as exc:
        raise OtpMailError("Unable to deliver verification email") from exc
