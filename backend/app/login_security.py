"""Phase 3A: internal login primitives, deliberately not an HTTP endpoint.

The future login orchestrator must enforce CSRF, IP and account limits, then
verify credentials and issue a login OTP. No session is created here.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.anti_bot import verify_captcha
from app.config import Settings
from app.models import ActivityLog, User
from app.password_security import hash_password, verify_password

LOGIN_CAPTCHA_ACTION = "login"
LOGIN_FAILURE_MESSAGE = "Invalid username or password."
CAPTCHA_FAILURE_MESSAGE = "CAPTCHA verification failed. Please try again."
_USERNAME = re.compile(r"[A-Za-z][A-Za-z0-9]{5,19}")
# One randomly salted, current-policy dummy hash per worker, not a real account
# or a login secret. Unknown users still incur the same Argon2id verification.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(32))


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True, strict=True)
    username: str = Field(max_length=255, repr=False, description="Username or email as typed; matching is case-insensitive.")
    password: str = Field(max_length=64, repr=False, description="Exact password; never trim or lowercase.")
    captcha_token: str | None = Field(default=None, max_length=8192, repr=False,
                                      description="Fresh CAPTCHA token; Turnstile action is login.")

    @field_validator("username")
    @classmethod
    def reject_database_invalid_text(cls, value: str) -> str:
        if "\x00" in value or any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise ValueError("Invalid username text")
        return value


@dataclass(frozen=True, repr=False)
class CredentialCheck:
    """Internal only. Never return or serialize this object to the browser."""
    account_id: UUID | None
    accepted: bool


async def verify_login_captcha(data: LoginRequest, *, settings: Settings,
                               client: httpx.AsyncClient | None = None) -> bool:
    return await verify_captcha(data.captcha_token, expected_action=LOGIN_CAPTCHA_ACTION,
                                settings=settings, client=client)


def login_identifier_filter(identifier: str):
    if "@" in identifier:
        return func.lower(User.email) == (identifier.lower() if len(identifier) <= 100 else "")
    return func.lower(User.username) == (identifier.lower() if _USERNAME.fullmatch(identifier) else "")


def check_login_credentials(db: Session, data: LoginRequest) -> CredentialCheck:
    """Read-only check within caller's transaction; no OTP/session or commit.

    The caller must apply CAPTCHA/CSRF and rate limits before invoking this.
    Keep the real account ID internal for future account lockout bookkeeping.
    """
    row = db.execute(select(User.id, User.password_hash, User.verified_at)
                     .where(login_identifier_filter(data.username))).one_or_none()
    # Always run a password verification, including unknown or unverified users.
    # Use a dummy hash for invalid password lengths; no password normalization.
    password_in_range = 8 <= len(data.password) <= 64
    real_candidate = row is not None and password_in_range
    digest = row.password_hash if real_candidate else _DUMMY_HASH
    matches = verify_password(digest, data.password)
    accepted = bool(real_candidate and matches and row.verified_at is not None)
    return CredentialCheck(account_id=row.id if row is not None else None,
                           accepted=accepted)


def record_login_failure(db: Session, data: LoginRequest, *,
                         result: CredentialCheck | None,
                         ip_address: str | None = None,
                         user_agent: str | None = None,
                         occurred_at: datetime | None = None) -> None:
    """Add a failure event; caller owns transaction and commit/rollback.

    None means CAPTCHA rejection, not a wrong-password attempt. The handout
    requires exact typed usernames for LOGIN_FAILED. Treat them as untrusted
    text in any monitoring UI. Never store passwords, tokens or raw exceptions.
    """
    if result is not None and result.accepted:
        raise ValueError("An accepted credential check is not a failure.")
    try:
        ip = str(ipaddress.ip_address(ip_address)) if ip_address else None
    except ValueError:
        ip = None
    db.add(ActivityLog(
        event_type="CAPTCHA_FAILED" if result is None else "LOGIN_FAILED",
        username_typed=None if result is None else data.username,
        user_id=None if result is None else result.account_id,
        ip_address=ip,
        user_agent=user_agent[:1024] if user_agent else None,
        details={"flow": "login"},
        **({"created_at": occurred_at} if occurred_at is not None else {}),
    ))
