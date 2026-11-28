"""Phase 2D revised: proposed minimal registration, verification and resend.

No login or vault functionality. Instructor acceptance of the reduced field
list and publication of the final Privacy Notice are still pending.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import uuid
from datetime import datetime, timezone, timedelta
from app.login_ip_block import lock_and_check_ip, IpPolicyError
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, Header
from pydantic import BaseModel, ConfigDict, Field, EmailStr, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.anti_bot import is_honeypot_filled, verify_captcha
from app.config import Settings
from app.security_policy import read_security_policy, SecurityPolicyUnavailable
from app.csrf import csrf_is_valid, csrf_token, reject_csrf
from app.database import get_engine
from app.models import (
    AccountSecurityState, ActivityLog, AuthenticationAnswer,
    OtpChallenge, PasswordHistory, User,
)
from app.otp_mailer import OtpMailError, send_otp_email
from app.otp_security import (
    OtpIssueError, OtpVerificationStatus, issue_otp, verify_otp,
)
from app.password_security import hash_password, hash_security_answer
from app.registration_validation import RegistrationCore
from app.registration_responses import (
    CSRF_DESCRIPTION, CSRF_RESPONSES, REGISTER_RESPONSES,
    VERIFY_RESPONSES, RESEND_RESPONSES,
)

logger = logging.getLogger("uvicorn.error.vernal")


def _safe_db_identifier(value):
    # Never stringify an exception or log PostgreSQL DETAIL / SQL parameters.
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_]+", value):
        return value
    return "unknown"


router = APIRouter(prefix="/api/auth", tags=["registration"])
PRIVACY_NOTICE_VERSION = "draft-v1"  # Must be replaced with the actual published notice.


def get_settings() -> Settings:
    return Settings()


def get_db():
    with Session(get_engine(), expire_on_commit=False) as db:
        yield db


def require_csrf(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    csrf_header: Annotated[str | None, Header(alias="X-CSRF-Token")] = None,
) -> None:
    if not csrf_is_valid(request, settings=settings):
        reject_csrf(db, request)


def _secret(settings: Settings) -> str:
    if settings.otp_hmac_key is None:
        raise HTTPException(status_code=503, detail="Verification service is not configured.")
    secret = settings.otp_hmac_key.get_secret_value()
    if not secret:
        raise HTTPException(status_code=503, detail="Verification service is not configured.")
    return secret


def _metadata(request: Request) -> dict[str, str | None]:
    raw_ip = request.client.host if request.client else ""
    try:
        ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        ip = None
    return {"ip_address": ip, "user_agent": request.headers.get("user-agent", "")[:1024]}


class RegistrationRequest(RegistrationCore):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    captcha_token: str | None = Field(default=None, repr=False, max_length=8192,
                                      description="A fresh token from the configured CAPTCHA provider is required; missing or rejected tokens return 400.")
    website: str | None = Field(default=None, description="Hidden field; leave empty.")


class RegistrationAvailabilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    username: str = Field(min_length=6, max_length=20, pattern=r"^[A-Za-z][A-Za-z0-9]{5,19}$")
    email: EmailStr
    captcha_token: str | None = Field(default=None, max_length=8192, repr=False)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value):
        if len(value) > 100:
            raise ValueError("Email must contain at most 100 characters.")
        return value.lower()


@router.post("/registration-availability", dependencies=[Depends(require_csrf)])
async def registration_availability(data: RegistrationAvailabilityRequest, request: Request,
                                    response: Response, db: Session = Depends(get_db),
                                    settings: Settings = Depends(get_settings)):
    # This intentionally reveals only whether either supplied identifier is unavailable.
    # A fresh CAPTCHA and a persistent per-IP quota limit enumeration abuse.
    if not await verify_captcha(data.captcha_token, expected_action="registration_availability", settings=settings):
        raise HTTPException(400, "CAPTCHA verification failed. Please try again.")
    info = _metadata(request)
    try:
        with db.begin():
            block = lock_and_check_ip(db, info["ip_address"])
            if block.blocked:
                raise HTTPException(429, "Too many attempts. Please try again later.", headers={"Retry-After": str(block.retry_after_seconds)})
            now = datetime.now(timezone.utc)
            since = now - timedelta(minutes=10)
            count = db.scalar(select(func.count()).select_from(ActivityLog).where(
                ActivityLog.event_type == "REGISTRATION_AVAILABILITY_CHECK",
                ActivityLog.ip_address == info["ip_address"], ActivityLog.created_at >= since))
            if count >= 10:
                raise HTTPException(429, "Too many registration checks. Please try again later.", headers={"Retry-After": "600"})
            db.add(ActivityLog(event_type="REGISTRATION_AVAILABILITY_CHECK", created_at=now, **info))
            unavailable = {
                "username": db.scalar(select(User.id).where(func.lower(User.username) == data.username.lower())) is not None,
                "email": db.scalar(select(User.id).where(func.lower(User.email) == data.email)) is not None,
            }
        response.headers["Cache-Control"] = "no-store"
        return unavailable
    except (SQLAlchemyError, IpPolicyError):
        raise HTTPException(503, "Account availability check is temporarily unavailable.") from None


class RegistrationVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    challenge_id: uuid.UUID
    otp: str = Field(repr=False, max_length=32, description="Six-digit email code as a string, including any leading zero.")


class RegistrationResendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    challenge_id: uuid.UUID
    captcha_token: str | None = Field(default=None, repr=False, max_length=8192,
                                      description="A fresh token from the configured CAPTCHA provider is required; missing or rejected tokens return 400.")


@router.get("/csrf", responses=CSRF_RESPONSES,
            description="Issue a CSRF token and a matching HttpOnly signature cookie, valid for one hour. A new token replaces the previous cookie.")
def get_csrf(response: Response, settings: Settings = Depends(get_settings)):
    return {"csrf_token": csrf_token(response, settings=settings)}


@router.post("/register", status_code=201, dependencies=[Depends(require_csrf)],
             responses=REGISTER_RESPONSES,
             description=CSRF_DESCRIPTION + " A successful registration returns 201 and an OTP challenge valid for five minutes in normal mode; use the returned timestamps in all modes. Supply a fresh CAPTCHA token. With Turnstile, widget action must be registration.")
async def register(
    data: RegistrationRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    # A bot is declined silently, as the instructor requires; no user is created.
    if is_honeypot_filled(data.website):
        response.status_code = 202
        return {"message": "If the details are accepted, check your email."}
    if not await verify_captcha(data.captcha_token, expected_action="registration", settings=settings):
        with db.begin():
            db.add(ActivityLog(event_type="CAPTCHA_FAILED", **_metadata(request), details={"flow": "registration"}))
        raise HTTPException(status_code=400, detail="CAPTCHA verification failed. Please try again.")

    secret = _secret(settings)
    info = _metadata(request)
    try:
        # One atomic transaction: no pending account if SMTP delivery fails.
        with db.begin():
            if db.scalar(select(User.id).where(func.lower(User.username) == data.username)):
                raise HTTPException(status_code=409, detail={"field": "username", "message": "This username is already registered."})
            if db.scalar(select(User.id).where(func.lower(User.email) == data.email)):
                raise HTTPException(status_code=409, detail={"field": "email", "message": "This email is already registered."})

            now = datetime.now(timezone.utc)
            digest = hash_password(data.password)
            account_id = uuid.uuid4()
            user = User(
                id=account_id, username=data.username, email=data.email,
                password_hash=digest, first_name=data.first_name,
                family_name=data.family_name, middle_initial=data.middle_initial, birthdate=data.birthdate,
                role="user", privacy_notice_version=PRIVACY_NOTICE_VERSION,
                privacy_consented_at=now,
            )
            db.add(user)
            # Persist the parent before adding dependent rows; flush is not a commit.
            db.flush()
            db.add(AccountSecurityState(user_id=account_id))
            db.add(PasswordHistory(user_id=account_id, password_hash=digest))
            for answer in data.security_questions:
                db.add(AuthenticationAnswer(
                    user_id=account_id, question_number=answer.question_number,
                    answer_hash=hash_security_answer(answer.answer),
                ))
            db.add(ActivityLog(event_type="REGISTERED", user_id=account_id, **info,
                               details={"notice_version": PRIVACY_NOTICE_VERSION}))
            db.flush()
            result = issue_otp(
                db, user_id=account_id, purpose="registration", secret_hex=secret,
                deliver=send_otp_email, manage_transaction=False, timers=read_security_policy(db, settings).timers, **info,
            )
    except OtpMailError as exc:
        raise HTTPException(status_code=503, detail="Unable to send verification email. Please try registration again.") from exc
    except OtpIssueError as exc:
        raise HTTPException(status_code=429 if exc.reason in ("cooldown", "rate_limited") else 400,
                            detail="Verification is unavailable. Try again later.") from exc
    except IntegrityError as exc:
        # Log only database metadata; classify actual identifier conflicts.
        # Never log exc, exc.orig, DETAIL, SQL,
        # parameters, request data, or traceback.
        original = exc.orig
        diag = getattr(original, "diag", None)
        logger.warning(
            "REGISTRATION_INTEGRITY_ERROR sqlstate=%s constraint=%s schema=%s table=%s column=%s",
            _safe_db_identifier(getattr(original, "sqlstate", None)),
            _safe_db_identifier(getattr(diag, "constraint_name", None)),
            _safe_db_identifier(getattr(diag, "schema_name", None)),
            _safe_db_identifier(getattr(diag, "table_name", None)),
            _safe_db_identifier(getattr(diag, "column_name", None)),
        )
        if (
            getattr(original, "sqlstate", None) == "23505"
            and getattr(diag, "constraint_name", None) in {
                "ux_users_username_ci", "ux_users_email_ci",
            }
        ):
            raise HTTPException(status_code=409, detail="One or more registration identifiers are already registered.") from None
        raise HTTPException(status_code=500, detail="Unable to complete registration. Please try again later.") from None

    except (SQLAlchemyError, SecurityPolicyUnavailable, ValueError):
        logger.warning("REGISTRATION_SERVICE_UNAVAILABLE")
        raise HTTPException(503, "Verification service temporarily unavailable.") from None

    response.headers["Cache-Control"] = "no-store"
    return {
        "message": "Registration saved. Verify the code sent to your email.",
        "challenge_id": str(result.challenge_id),
        "expires_at": result.expires_at,
        "next_resend_at": result.next_resend_at,
    }


@router.post("/verify-registration", dependencies=[Depends(require_csrf)],
             responses=VERIFY_RESPONSES,
             description=CSRF_DESCRIPTION + " Submit the current challenge ID and six-digit code. Three wrong attempts invalidate the code. Successful verification does not log the user in.")
def verify_registration(
    data: RegistrationVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    status = verify_otp(
        db, user_id=None, purpose="registration",
        challenge_id=data.challenge_id, code=data.otp, secret_hex=_secret(settings),
        **_metadata(request),
    )
    if status is not OtpVerificationStatus.VERIFIED:
        raise HTTPException(status_code=400, detail="Invalid, expired, or already used verification code.")
    return {"message": "Account verified successfully."}


@router.post("/resend-registration-otp", dependencies=[Depends(require_csrf)],
             responses=RESEND_RESPONSES,
             description=CSRF_DESCRIPTION + " Submit the latest challenge ID and a fresh CAPTCHA token. With Turnstile, widget action must be registration_resend. Normal mode has a 60-second cooldown and a limit of three per 15 minutes; use returned timestamps and Retry-After for the effective policy.")
async def resend_registration_otp(
    data: RegistrationResendRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    if not await verify_captcha(data.captcha_token, expected_action="registration_resend", settings=settings):
        with db.begin():
            db.add(ActivityLog(event_type="CAPTCHA_FAILED", **_metadata(request), details={"flow": "registration_resend"}))
        raise HTTPException(status_code=400, detail="CAPTCHA verification failed. Please try again.")
    secret = _secret(settings)
    try:
        with db.begin():
            # An unpredictable challenge ID identifies the pending account.
            # Do not require ID Number, username or email to verify/resend.
            challenge = db.scalar(
                select(OtpChallenge).where(
                    OtpChallenge.id == data.challenge_id,
                    OtpChallenge.purpose == "registration",
                )
            )
            if challenge is None:
                raise HTTPException(status_code=400, detail="Verification request is unavailable.")
            user = db.scalar(select(User).where(User.id == challenge.user_id).with_for_update())
            if user is None or user.verified_at is not None:
                raise HTTPException(status_code=400, detail="Verification request is unavailable.")
            last = db.scalar(select(OtpChallenge)
                             .where(OtpChallenge.user_id == user.id,
                                    OtpChallenge.purpose == "registration")
                             .order_by(OtpChallenge.created_at.desc(), OtpChallenge.id.desc())
                             .limit(1))
            if last is None or last.id != data.challenge_id:
                raise HTTPException(status_code=400, detail="Verification request is unavailable.")
            result = issue_otp(
                db, user_id=user.id, purpose="registration", secret_hex=secret,
                deliver=send_otp_email, manage_transaction=False, timers=read_security_policy(db, settings).timers, **_metadata(request),
            )
    except OtpIssueError as exc:
        headers = ({"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else None)
        raise HTTPException(status_code=429 if exc.reason in ("cooldown", "rate_limited") else 400,
                            detail="Please wait before requesting another code.", headers=headers) from exc
    except OtpMailError as exc:
        raise HTTPException(status_code=503, detail="Unable to send verification email right now.") from exc
    except (SQLAlchemyError, SecurityPolicyUnavailable, ValueError):
        logger.warning("REGISTRATION_SERVICE_UNAVAILABLE")
        raise HTTPException(503, "Verification service temporarily unavailable.") from None
    return {"message": "A new verification code has been sent.",
            "challenge_id": str(result.challenge_id), "expires_at": result.expires_at,
            "next_resend_at": result.next_resend_at,
            "resends_remaining_in_window": result.resends_remaining_in_window}
