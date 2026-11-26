"""Internal security alert email delivery, separate from the login transaction."""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from email_validator import EmailNotValidError, validate_email
from sqlalchemy.orm import Session

from app.config import Settings
from app.login_lockout import PendingLockoutAlert
from app.models import ActivityLog


class AlertMailError(RuntimeError):
    """Safe generic mail error; never log underlying SMTP exceptions."""


def _validate_reset_url(reset_url: str, settings: Settings) -> str:
    try:
        url = urlsplit(reset_url)
        local_dev = (settings.app_env == "development" and url.scheme == "http"
                     and url.hostname in {"localhost", "127.0.0.1", "::1"})
        if (not url.hostname or (url.scheme != "https" and not local_dev)
                or url.username is not None or url.password is not None
                or url.query or url.fragment or any(c.isspace() or not c.isprintable() for c in reset_url)):
            raise ValueError
    except (ValueError, TypeError):
        raise AlertMailError("Invalid configured password reset URL") from None
    return reset_url


def build_lockout_message(alert: PendingLockoutAlert, *, settings: Settings,
                          reset_url: str) -> EmailMessage:
    # reset_url is trusted deployment configuration, never a request Host header.
    link = _validate_reset_url(reset_url, settings)
    try:
        recipient = validate_email(alert.recipient, check_deliverability=False).normalized
        sender = validate_email(settings.smtp_from_address, check_deliverability=False).normalized
    except EmailNotValidError:
        raise AlertMailError("Invalid email configuration or recipient") from None
    if alert.occurred_at.tzinfo is None:
        raise AlertMailError("Invalid alert timestamp")
    local = alert.occurred_at.astimezone(ZoneInfo("Asia/Manila"))
    msg = EmailMessage()
    msg["From"], msg["To"] = sender, recipient
    msg["Subject"] = "Failed sign-in attempts on your account"
    msg.set_content(
        "Vernal security alert\n\n"
        f"Failed attempts: {alert.failed_attempts}\n"
        f"Date and time: {local:%Y-%m-%d %I:%M:%S %p} Philippine time\n"
        f"IP address: {alert.ip_address or 'Unavailable'}\n"
        f"Browser or device: {alert.user_agent or 'Unavailable'}\n\n"
        "If this was not you, reset your password now:\n"
        f"{link}\n"
    )
    return msg


def send_lockout_alert(alert: PendingLockoutAlert, *, settings: Settings,
                       reset_url: str) -> None:
    if settings.smtp_security not in {"starttls", "ssl"}:
        raise AlertMailError("Encrypted SMTP is required")
    if not settings.smtp_username or settings.smtp_password is None or not settings.smtp_password.get_secret_value():
        raise AlertMailError("SMTP is not configured")
    message = build_lockout_message(alert, settings=settings, reset_url=reset_url)
    try:
        if settings.smtp_security == "ssl":
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=10,
                                  context=ssl.create_default_context()) as smtp:
                smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
                smtp.send_message(message)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
                smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
                smtp.send_message(message)
    except (smtplib.SMTPException, OSError):
        raise AlertMailError("Unable to deliver security alert") from None


def deliver_committed_alert(alert: PendingLockoutAlert, *, settings: Settings,
                            reset_url: str, session_factory) -> bool:
    """Call once, only after the lockout transaction successfully commits.

    SMTP failure never rolls back the lockout or leaks to the login response.
    Log successful delivery (or a safe failure event) in a separate transaction.
    No durable outbox or automatic retry yet: crash-safe exactly-once delivery
    is not guaranteed. The future route must not return delivery status to users.
    """
    try:
        send_lockout_alert(alert, settings=settings, reset_url=reset_url)
        sent = True
    except AlertMailError:
        sent = False
    with session_factory() as db, db.begin():
        db.add(ActivityLog(event_type="ALERT_EMAIL_SENT" if sent else "ALERT_EMAIL_FAILED",
                           user_id=alert.user_id, ip_address=alert.ip_address,
                           user_agent=alert.user_agent,
                           details={"reason": "lockout", "tier": alert.tier,
                                    "failed_attempts": alert.failed_attempts}))
    return sent


def send_password_changed(recipient, occurred_at, meta, *, settings):
    """Password changed notification, no password or grant in email."""
    link = _validate_reset_url(settings.password_reset_url, settings)
    try:
        sender = validate_email(settings.smtp_from_address, check_deliverability=False).normalized
        recipient = validate_email(recipient, check_deliverability=False).normalized
    except EmailNotValidError:
        raise AlertMailError('Invalid email configuration') from None
    if settings.smtp_security not in ('ssl', 'starttls') or not settings.smtp_username or not settings.smtp_password:
        raise AlertMailError('Encrypted SMTP is required')
    local = occurred_at.astimezone(ZoneInfo('Asia/Manila'))
    msg = EmailMessage()
    msg['From'], msg['To'], msg['Subject'] = sender, recipient, 'Your password was changed'
    msg.set_content(f'Vernal security alert\n\nYour password was changed.\nDate and time: {local:%Y-%m-%d %I:%M:%S %p} Philippine time\nIP address: {meta["client_ip"]}\nBrowser or device: {meta["user_agent"]}\n\nIf this was not you, reset your password now:\n{link}\n')
    try:
        if settings.smtp_security == 'ssl':
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=10, context=ssl.create_default_context()) as smtp:
                smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value()); smtp.send_message(msg)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
                smtp.ehlo(); smtp.starttls(context=ssl.create_default_context()); smtp.ehlo()
                smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value()); smtp.send_message(msg)
    except (smtplib.SMTPException, OSError):
        raise AlertMailError('Unable to deliver security alert') from None


def deliver_password_changed(uid, recipient, occurred_at, meta, *, settings, session_factory):
    import logging
    try:
        try:
            send_password_changed(recipient, occurred_at, meta, settings=settings)
            sent=True
        except AlertMailError:
            sent=False
        with session_factory() as db, db.begin():
            db.add(ActivityLog(event_type='ALERT_EMAIL_SENT' if sent else 'ALERT_EMAIL_FAILED', user_id=uid,
                ip_address=meta['client_ip'], user_agent=meta['user_agent'], details={'reason':'password_changed'}))
    except Exception:
        logging.getLogger('uvicorn.error.vernal').warning('PASSWORD_CHANGED_ALERT_UNAVAILABLE')
