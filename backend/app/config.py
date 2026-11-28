"""Configuration is loaded from backend/.env, never hard-coded in source."""
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    app_env: str = "development"
    # Master permission only; the runtime toggle is stored in PostgreSQL.
    allow_security_demo_mode: bool = False
    # Applied only while the development-only demo policy is active.
    demo_ip_failure_threshold: int = Field(default=3, ge=3, le=10)
    db_host: str = "127.0.0.1"
    db_port: int = 5432
    db_name: str = "vernal_db"
    db_user: str = "vernal_app"
    db_password: SecretStr | None = None

    # Google reCAPTCHA v2 secret is backend-only. Never NEXT_PUBLIC_.
    recaptcha_secret_key: SecretStr | None = None
    # Comma-separated hostnames, e.g. localhost,vernal.example (no scheme or port).
    recaptcha_allowed_hostnames: str = "localhost"

    # Select exactly one provider. Never fall back automatically after rejection.
    captcha_provider: Literal["recaptcha", "turnstile"] = "recaptcha"
    turnstile_secret_key: SecretStr | None = None
    turnstile_allowed_hostnames: str = "localhost,127.0.0.1"

    # Independent secret used to protect low-entropy six-digit OTPs in the DB.
    # Generate: python -c "import secrets; print(secrets.token_hex(32))"
    otp_hmac_key: SecretStr | None = None
    vault_encryption_key: SecretStr | None = None

    # Trusted URL; never build from request headers. Set actual HTTPS URL in production.
    password_reset_url: str = "http://localhost:3000/forgot-password"

    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: SecretStr | None = None
    smtp_from_address: str = ""
    # starttls (587) or ssl (465); plain SMTP is deliberately unsupported.
    smtp_security: str = "starttls"

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )
