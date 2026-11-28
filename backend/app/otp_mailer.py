"""SMTP OTP delivery. No email or OTP codes are printed or logged."""
from __future__ import annotations

import smtplib
import ssl
from datetime import datetime
from email.message import EmailMessage
from html import escape
from zoneinfo import ZoneInfo

from email_validator import EmailNotValidError, validate_email

from app.config import Settings

_SUBJECTS = {
    "registration": "Vernal — Verify your account",
    "login": "Vernal — Your log-in code",
    "password_change": "Vernal — Account password change code",
    "password_reset": "Vernal — Password reset code",
}


# Match the Vernal frontend's Geist typography, navy surfaces and mint accent.
# Email clients may not support Geist; use the same system-font fallbacks.
_INTROS = {
    "registration": "Use this code to verify your email address and finish creating your account.",
    "login": "Use this code to complete your sign-in to Vernal.",
    "password_change": "Use this code to authorize the requested change to your account password.",
    "password_reset": "Use this code to continue your account recovery and reset your password.",
}


def _otp_html(purpose: str, code: str, expiry: str) -> str:
    title = escape(_SUBJECTS[purpose].split(" — ", 1)[-1])
    intro = escape(_INTROS[purpose])
    safe_code = escape(code)
    safe_expiry = escape(expiry)
    # Table layout and inline styles deliberately avoid remote images, fonts,
    # tracking pixels, scripts, links, and unsupported layout dependencies.
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="supported-color-schemes" content="dark">
<title>{title}</title></head>
<body bgcolor="#080f19" style="margin:0;padding:0;background-color:#080f19;color:#eff8f7;font-family:Geist,'Segoe UI',Arial,sans-serif;-webkit-text-size-adjust:100%;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#080f19" style="background-color:#080f19;">
<tr><td align="center" style="padding:32px 12px;">
<!--[if mso]><table role="presentation" width="520" cellspacing="0" cellpadding="0" border="0"><tr><td><![endif]-->
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:520px;">
<tr><td style="padding:0 8px 20px;color:#eff8f7;font-size:30px;line-height:36px;font-weight:800;letter-spacing:-2px;">vernal<span style="color:#83e4ca;">.</span></td></tr>
<tr><td bgcolor="#101e29" style="background-color:#101e29;border:1px solid #30434d;border-radius:16px;padding:0;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
<tr><td height="4" bgcolor="#83e4ca" style="height:4px;line-height:4px;font-size:0;background-color:#83e4ca;border-radius:15px 15px 0 0;">&nbsp;</td></tr>
<tr><td style="padding:28px 24px 26px;">
<p style="margin:0 0 12px;color:#83e4ca;font-size:11px;font-weight:700;line-height:18px;letter-spacing:1.7px;">ACCOUNT SECURITY &nbsp;/&nbsp; VERIFICATION</p>
<h1 style="margin:0 0 12px;font-size:27px;line-height:34px;letter-spacing:-0.9px;font-weight:700;color:#eff8f7;">{title}</h1>
<p style="margin:0 0 24px;color:#a2b6c0;font-size:15px;line-height:24px;">{intro}</p>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#0b1721" style="background-color:#0b1721;border:1px solid #30434d;border-radius:12px;">
<tr><td align="center" style="padding:22px 8px 20px;">
<p style="margin:0 0 12px;color:#a2b6c0;font-size:11px;line-height:18px;letter-spacing:1.5px;font-weight:600;">YOUR VERIFICATION CODE</p>
<p dir="ltr" style="margin:0;color:#83e4ca;font-family:'Geist Mono',Consolas,'Courier New',monospace;font-size:36px;line-height:46px;letter-spacing:5px;font-weight:700;">{safe_code}</p>
</td></tr></table>
<p style="margin:18px 0 4px;color:#eff8f7;font-size:13px;line-height:20px;font-weight:600;">This code expires at</p>
<p style="margin:0 0 24px;color:#a2b6c0;font-size:13px;line-height:20px;">{safe_expiry} Philippine time.</p>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#153b3a" style="background-color:#153b3a;border:1px solid #315b57;border-radius:10px;">
<tr><td style="padding:14px 16px;color:#d6efea;font-size:13px;line-height:21px;"><strong style="color:#83e4ca;">Keep your code private.</strong><br>Never share this code with anyone. If you did not request this code, ignore this email and consider changing your password.</td></tr></table>
</td></tr></table></td></tr>
<tr><td style="padding:20px 8px 0;color:#a2b6c0;font-size:12px;line-height:19px;">Vernal &middot; Account security<br>This is an automated verification email.</td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr></table>
</body></html>"""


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
    expiry_text = f"{local_expiry:%Y-%m-%d %I:%M:%S %p}"
    msg.set_content(
        f"Vernal — {_SUBJECTS[purpose].split(' — ', 1)[-1]}\n\n"
        f"{_INTROS[purpose]}\n\n"
        f"Your one-time verification code is: {code}\n"
        f"This code expires at {expiry_text} Philippine time.\n\n"
        "Never share this code with anyone.\n"
        "If you did not request this code, ignore this email and consider "
        "changing your password.\n"
    )
    msg.add_alternative(_otp_html(purpose, code, expiry_text), subtype="html")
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
