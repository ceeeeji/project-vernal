"""Internal security alert email delivery, separate from the login transaction."""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from html import escape
from datetime import timedelta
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
    # Keep reset_url in the signature for existing callers; lockout alerts are link-free.
    try:
        recipient = validate_email(alert.recipient, check_deliverability=False).normalized
        sender = validate_email(settings.smtp_from_address, check_deliverability=False).normalized
    except EmailNotValidError:
        raise AlertMailError("Invalid email configuration or recipient") from None
    if alert.occurred_at.tzinfo is None:
        raise AlertMailError("Invalid alert timestamp")
    local = alert.occurred_at.astimezone(ZoneInfo("Asia/Manila"))
    until = local + timedelta(seconds=alert.lockout_seconds)
    duration = f"{alert.lockout_seconds} second{'s' if alert.lockout_seconds != 1 else ''}"
    unlock = f"{until:%Y-%m-%d %I:%M:%S %p} Philippine time"
    msg = EmailMessage()
    msg["From"], msg["To"] = sender, recipient
    msg["Subject"] = "Vernal — Account temporarily locked"
    msg.set_content(
        "Vernal security alert\n\n"
        f"Your account was temporarily locked for {duration} following failed authentication attempts.\n"
        f"Account lockout ends at: {unlock}\n"
        "Other security restrictions may still apply.\n\n"
        f"Failed attempts: {alert.failed_attempts}\n"
        f"Date and time: {local:%Y-%m-%d %I:%M:%S %p} Philippine time\n"
        f"IP address: {alert.ip_address or 'Unavailable'}\n"
        f"Browser or device: {alert.user_agent or 'Unavailable'}\n\n"
        "If this was not you, open Vernal directly and reset your password when you can access it safely.\n"
    )
    msg.add_alternative(_lockout_html(alert, local, duration, unlock), subtype="html")
    return msg


def _lockout_html(alert, local, duration, unlock):
    # All request-derived metadata is escaped. No external images or fonts.
    rows = [("Failed attempts", str(alert.failed_attempts)),
            ("Date and time", f"{local:%Y-%m-%d %I:%M:%S %p} Philippine time"),
            ("IP address", alert.ip_address or "Unavailable"),
            ("Browser or device", alert.user_agent or "Unavailable")]
    details = "".join(f'<tr><td style="padding:8px 0;color:#a2b6c0;font-size:12px;vertical-align:top;width:36%;">{escape(k)}</td><td style="padding:8px 0;color:#eff8f7;font-size:13px;word-break:break-word;">{escape(v)}</td></tr>' for k,v in rows)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>Account temporarily locked</title></head>
<body style="margin:0;background:#080f19;color:#eff8f7;font-family:Geist,'Segoe UI',Arial,sans-serif;" bgcolor="#080f19">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" bgcolor="#080f19"><tr><td align="center" style="padding:32px 12px;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;"><tr><td style="padding:0 8px 20px;font-size:30px;font-weight:800;letter-spacing:-2px;color:#eff8f7;">vernal<span style="color:#83e4ca;">.</span></td></tr>
<tr><td bgcolor="#101e29" style="border:1px solid #30434d;border-top:4px solid #f19491;border-radius:16px;padding:28px 24px;">
<p style="margin:0 0 12px;font-size:11px;font-weight:700;letter-spacing:1.7px;color:#83e4ca;">ACCOUNT SECURITY / ALERT</p>
<h1 style="margin:0 0 12px;font-size:27px;line-height:34px;letter-spacing:-.9px;color:#eff8f7;">Account temporarily locked.</h1>
<p style="margin:0 0 20px;color:#a2b6c0;font-size:15px;line-height:24px;">Your account was temporarily locked following failed authentication attempts.</p>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" bgcolor="#30212b" style="border:1px solid #793b44;border-radius:10px;"><tr><td style="padding:16px;color:#ffc8c2;font-size:13px;line-height:21px;"><strong style="color:#ffb2ac;">Lockout duration: {escape(duration)}</strong><br>Account lockout ends at {escape(unlock)}. Other security restrictions may still apply.</td></tr></table>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:14px 0 20px;">{details}</table>
<p style="margin:0 0 16px;color:#a2b6c0;font-size:13px;line-height:21px;">If this was not you, open Vernal directly and reset your password when you can access it safely.</p>
</td></tr><tr><td style="padding:20px 8px 0;color:#a2b6c0;font-size:12px;line-height:19px;">Vernal &middot; Account security<br>This is an automated security alert.</td></tr></table></td></tr></table></body></html>"""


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
                                    "failed_attempts": alert.failed_attempts,
                                    "lockout_seconds": alert.lockout_seconds}))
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
