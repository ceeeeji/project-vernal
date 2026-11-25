"""OpenAPI-only descriptions of existing registration responses.

These models document the current HTTP contract; they do not alter runtime
serialization, error handling, authentication, or database state.
"""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class CsrfResponse(BaseModel):
    csrf_token: str = Field(description="Send in X-CSRF-Token with the matching HttpOnly cookie.")


class MessageResponse(BaseModel):
    message: str


class RegistrationCreatedResponse(MessageResponse):
    challenge_id: UUID = Field(description="Opaque verification challenge, not an account ID.")
    expires_at: datetime = Field(description="OTP expiration timestamp (UTC).")
    next_resend_at: datetime = Field(description="Earliest resend timestamp (UTC).")


class RegistrationResentResponse(RegistrationCreatedResponse):
    challenge_id: UUID = Field(description="New challenge ID. Replace the previous ID after every successful resend.")
    resends_remaining_in_window: int = Field(ge=0, le=3, description="Remaining resends in the current rate-limit window.")


class AuthErrorResponse(BaseModel):
    detail: str


class DuplicateFieldDetail(BaseModel):
    field: Literal["username", "email"]
    message: str


class DuplicateRegistrationResponse(BaseModel):
    detail: str | DuplicateFieldDetail


class SafeValidationIssue(BaseModel):
    loc: list[str | int]
    msg: str
    type: str


class SafeValidationResponse(BaseModel):
    detail: list[SafeValidationIssue]


CSRF_DESCRIPTION = (
    "First GET /api/auth/csrf. Send the returned token in X-CSRF-Token and "
    "the matching vernal_csrf_sig cookie with this request. Missing or invalid "
    "CSRF credentials return 403, not 422. Use credentials: 'include' in browser fetch."
)

CSRF_RESPONSES = {
    200: {"model": CsrfResponse, "description": "Token and matching signature cookie issued.",
          "headers": {"Set-Cookie": {"description": "vernal_csrf_sig; HttpOnly; SameSite=Lax; Path=/api/auth; Max-Age=3600; Secure outside development.",
                                      "schema": {"type": "string"}}}},
}

COMMON_ERRORS = {
    403: {"model": AuthErrorResponse, "description": "Missing, invalid or expired CSRF token/cookie."},
    422: {"model": SafeValidationResponse, "description": "Input validation failed. Returns loc, msg and type only; model-level errors may have loc=['body']."},
}

REGISTER_RESPONSES = {
    201: {"model": RegistrationCreatedResponse, "description": "Pending account created and OTP sent; not activated yet."},
    202: {"model": MessageResponse, "description": "Generic acknowledgement only. No verification challenge returned; do not treat as account creation."},
    400: {"model": AuthErrorResponse, "description": "CAPTCHA rejected or verification unavailable."},
    409: {"model": DuplicateRegistrationResponse, "description": "Duplicate identifier. Detail can be a field/message object or a generic string."},
    429: {"model": AuthErrorResponse, "description": "OTP issuance rate limited."},
    500: {"model": AuthErrorResponse, "description": "Unexpected database integrity failure; no database details disclosed."},
    503: {"model": AuthErrorResponse, "description": "Verification service not configured or email delivery failed."},
    **COMMON_ERRORS,
}

VERIFY_RESPONSES = {
    200: {"model": MessageResponse, "description": "Account verified; no login session or access token issued."},
    400: {"model": AuthErrorResponse, "description": "Invalid, expired, superseded, unknown or used code/challenge."},
    503: {"model": AuthErrorResponse, "description": "Verification service not configured."},
    **COMMON_ERRORS,
}

RESEND_RESPONSES = {
    200: {"model": RegistrationResentResponse, "description": "New OTP sent; replace the previous challenge ID and timestamps."},
    400: {"model": AuthErrorResponse, "description": "CAPTCHA rejected, verification request unavailable, or OTP issuance refused."},
    429: {"model": AuthErrorResponse, "description": "Resend cooldown or rate limit reached.",
          "headers": {"Retry-After": {"description": "Seconds to wait, when supplied by the OTP service.", "schema": {"type": "integer", "minimum": 1}}}},
    503: {"model": AuthErrorResponse, "description": "Verification service not configured or email delivery failed."},
    **COMMON_ERRORS,
}
