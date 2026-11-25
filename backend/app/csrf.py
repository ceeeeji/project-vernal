"""Stateless signed double-submit CSRF protection for the three registration POSTs.

A random token is returned to the first-party client, while an HttpOnly cookie
holds its HMAC signature. Both are required for every state-changing request.
This protects the unauthenticated registration flow; authenticated forms will
use the same mechanism with additional per-session binding in a later phase.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import ipaddress

from fastapi import HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import ActivityLog
from app.otp_security import _key_bytes

COOKIE_NAME = "vernal_csrf_sig"
HEADER_NAME = "X-CSRF-Token"
CSRF_MAX_AGE_SECONDS = 3600


def _signature(token: str, key_hex: str) -> str:
    key = _key_bytes(key_hex)
    return hmac.new(key, ("vernal-csrf-v1|" + token).encode(), hashlib.sha256).hexdigest()


def csrf_token(response: Response, *, settings: Settings) -> str:
    if settings.otp_hmac_key is None:
        raise RuntimeError("OTP_HMAC_KEY must be configured before enabling CSRF")
    token = f"{int(time.time())}.{secrets.token_urlsafe(32)}"
    signature = _signature(token, settings.otp_hmac_key.get_secret_value())
    response.set_cookie(
        COOKIE_NAME, signature,
        httponly=True,
        secure=settings.app_env.lower() != "development",
        samesite="lax",
        max_age=CSRF_MAX_AGE_SECONDS,
        path="/api/auth",
    )
    response.headers["Cache-Control"] = "no-store"
    return token


def csrf_is_valid(request: Request, *, settings: Settings) -> bool:
    supplied = request.headers.get(HEADER_NAME)
    signature = request.cookies.get(COOKIE_NAME)
    if not supplied or not signature or not (16 <= len(supplied) <= 128):
        return False
    issued_text, sep, nonce = supplied.partition(".")
    if not sep or not issued_text.isascii() or not issued_text.isdecimal() or len(nonce) < 32:
        return False
    issued = int(issued_text)
    age_seconds = time.time() - issued
    if age_seconds < -30 or age_seconds > CSRF_MAX_AGE_SECONDS:
        return False
    if settings.otp_hmac_key is None:
        return False
    expected = _signature(supplied, settings.otp_hmac_key.get_secret_value())
    return hmac.compare_digest(expected, signature)


def reject_csrf(db: Session, request: Request) -> None:
    """Record an incident before refusing it; never store submitted values."""
    raw_ip = request.client.host if request.client else ""
    try:
        ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        ip = None
    with db.begin():
        db.add(ActivityLog(
            event_type="CSRF_REJECTED", ip_address=ip,
            user_agent=request.headers.get("user-agent", "")[:1024],
            details={"path": request.url.path},
        ))
    raise HTTPException(status_code=403, detail="Security verification failed. Refresh and try again.")
