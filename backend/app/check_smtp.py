"""Optional explicit SMTP check: python -m app.check_smtp recipient@example.com

Sends a harmless test email (NOT an OTP) to an inbox you control.
Does not access or change the database. Do not use arbitrary recipients.
"""
from __future__ import annotations
import argparse
import smtplib
import ssl
from email.message import EmailMessage

from email_validator import EmailNotValidError, validate_email
from app.config import Settings


def main() -> None:
    parser = argparse.ArgumentParser(description="Send one Vernal SMTP test email")
    parser.add_argument("recipient", help="An email inbox you own and can open")
    args = parser.parse_args()
    cfg = Settings()
    if cfg.smtp_security not in ("starttls", "ssl"):
        raise SystemExit("Encrypted SMTP is required")
    if not cfg.smtp_from_address or not cfg.smtp_username or not cfg.smtp_password:
        raise SystemExit("Configure SMTP_USERNAME, SMTP_PASSWORD and SMTP_FROM_ADDRESS")
    try:
        to = validate_email(args.recipient, check_deliverability=False).normalized
        sender = validate_email(cfg.smtp_from_address, check_deliverability=False).normalized
    except EmailNotValidError:
        raise SystemExit("Invalid sender or recipient address") from None

    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, "Vernal SMTP connection test"
    msg.set_content("Vernal SMTP is working. This is only a test; it is not an OTP.\n")
    try:
        if cfg.smtp_security == "ssl":
            with smtplib.SMTP_SSL(
                cfg.smtp_host, cfg.smtp_port, timeout=10,
                context=ssl.create_default_context(),
            ) as client:
                client.login(cfg.smtp_username, cfg.smtp_password.get_secret_value())
                client.send_message(msg)
        else:
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10) as client:
                client.ehlo()
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
                client.login(cfg.smtp_username, cfg.smtp_password.get_secret_value())
                client.send_message(msg)
    except (smtplib.SMTPException, OSError):
        raise SystemExit("SMTP check failed; verify configuration and app password.") from None
    print("SMTP test email sent. Check your inbox.")


if __name__ == "__main__":
    main()
