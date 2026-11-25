"""Server-side reCAPTCHA v2 verification and registration honeypot.

Phase 2B SECURITY PRIMITIVES ONLY. No registration/login/recovery route exists yet.
When adding those routes, call these functions *before* accepting the operation,
and log CAPTCHA_FAILED when verification is rejected.
"""
from __future__ import annotations

import httpx

from app.config import Settings

# Fixed trusted Google endpoint; never accept a URL supplied by a client.
_SITEVERIFY_URL = "https://www.google.com/recaptcha/api/siteverify"
_MAX_TOKEN_LENGTH = 8192


def is_honeypot_filled(website: str | None) -> bool:
    """Only registration has a hidden `website` field. Any filled value fails."""
    return bool(website)


def _allowed_hostnames(value: str) -> set[str]:
    """Parse strict hostnames, not wildcard domains or URL prefixes."""
    names = {hostname.strip().lower() for hostname in value.split(",") if hostname.strip()}
    return {name for name in names if "://" not in name and "/" not in name and ":" not in name}


async def verify_recaptcha_v2(
    token: str | None,
    *,
    settings: Settings | None = None,
    client: httpx.AsyncClient | None = None,
) -> bool:
    """True only when Google approves a token from an allowlisted hostname.

    Fail closed for missing configuration, missing/invalid tokens, network errors,
    bad JSON, unexpected hostnames, and any Google error codes. In particular,
    newer SiteVerify responses can include success=true AND "Over free quota.".
    Such responses MUST be rejected.
    """
    if not isinstance(token, str) or not (1 <= len(token) <= _MAX_TOKEN_LENGTH):
        return False
    config = settings if settings is not None else Settings()
    if config.recaptcha_secret_key is None:
        return False
    secret = config.recaptcha_secret_key.get_secret_value()
    if not secret:
        return False
    allowed = _allowed_hostnames(config.recaptcha_allowed_hostnames)
    if not allowed:
        return False

    async def call_google(http_client: httpx.AsyncClient) -> bool:
        try:
            response = await http_client.post(
                _SITEVERIFY_URL,
                data={"secret": secret, "response": token},
            )
            response.raise_for_status()
            result = response.json()
        except (httpx.HTTPError, ValueError, TypeError):
            return False
        if not isinstance(result, dict):
            return False
        if result.get("success") is not True:
            return False
        if result.get("error-codes"):
            return False
        hostname = result.get("hostname")
        if not isinstance(hostname, str) or hostname.strip().lower() not in allowed:
            return False
        return True

    if client is not None:
        return await call_google(client)
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as safe_client:
        return await call_google(safe_client)


async def verify_registration_antibot(
    token: str | None,
    *,
    website: str | None,
    settings: Settings | None = None,
    client: httpx.AsyncClient | None = None,
) -> bool:
    """Silently reject populated registration honeypots without calling Google."""
    if is_honeypot_filled(website):
        return False
    return await verify_recaptcha_v2(token, settings=settings, client=client)
