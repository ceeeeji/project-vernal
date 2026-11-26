"""Development-only administrator policy settings."""
import logging
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from app.config import Settings
from app.login_api import require_session_csrf
from app.models import ActivityLog, SecurityDemoConfig
from app.registration_api import get_db, get_settings
from app.registration_responses import AuthErrorResponse, SafeValidationResponse
from app.security_policy import (SecurityTimers, SecurityPolicySnapshot,
    SecurityPolicyUnavailable, demo_allowed, read_security_policy)
from app.session_security import SESSION_COOKIE, check_session

router = APIRouter(prefix='/api/admin', tags=['admin security configuration'])
logger = logging.getLogger('uvicorn.error.vernal')

class DemoTimerUpdate(BaseModel):
    """Full replacement: no implicit timer resets."""
    model_config = ConfigDict(extra='forbid', strict=True)
    otp_expiration_seconds: int = Field(ge=1, le=3600)
    otp_resend_cooldown_seconds: int = Field(ge=1, le=3600)
    otp_resend_window_seconds: int = Field(ge=1, le=3600)
    lockout_tier1_seconds: int = Field(ge=1, le=3600)
    lockout_tier2_seconds: int = Field(ge=1, le=3600)
    lockout_tier3_seconds: int = Field(ge=1, le=3600)
    ip_failure_window_seconds: int = Field(ge=1, le=3600)
    ip_block_seconds: int = Field(ge=1, le=3600)
    session_idle_seconds: int = Field(ge=1, le=3600)

class DemoConfigUpdate(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    enabled: bool
    demo_timers: DemoTimerUpdate

ERRORS = {
    401: {'model': AuthErrorResponse, 'description': 'No active session.'},
    403: {'model': AuthErrorResponse, 'description': 'Administrator access, development permission or session CSRF required.'},
    422: {'model': SafeValidationResponse, 'description': 'Invalid configuration.'},
    503: {'model': AuthErrorResponse, 'description': 'Configuration unavailable.'},
}

def _authorize(db, request, settings):
    info = check_session(db, request.cookies.get(SESSION_COOKIE))
    if info is None:
        raise HTTPException(401, 'Session expired or unavailable. Please sign in.')
    if info.role != 'admin':
        raise HTTPException(403, 'Administrator access required.')
    if not demo_allowed(settings):
        raise HTTPException(403, 'Demonstration configuration is unavailable.')
    return info

def _unavailable():
    logger.warning('ADMIN_DEMO_CONFIG_UNAVAILABLE')
    return HTTPException(503, 'Security configuration is temporarily unavailable.')

@router.get('/security-demo', response_model=SecurityPolicySnapshot, responses=ERRORS,
            description='Administrator-only, development-only stored policy. Passive; does not extend session. Returns effective durations; existing absolute deadlines are preserved.')
def get_demo_config(request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    try:
        with db.begin():
            _authorize(db, request, settings)
            return read_security_policy(db, settings)
    except (SQLAlchemyError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None

@router.put('/security-demo', response_model=SecurityPolicySnapshot, responses=ERRORS,
            dependencies=[Depends(require_session_csrf)],
            description='Requires administrator session cookie and session-bound X-CSRF-Token from GET /api/auth/session-csrf, with matching signature cookie. Full replacement of enabled and all nine demo timers (1–3600 integer seconds). Changes and audit event commit atomically. New OTPs, lockouts, IP bans and session activity use the updated durations. Existing absolute deadlines are preserved; rolling windows use the current policy.')
def put_demo_config(data: DemoConfigUpdate, request: Request, db: Session = Depends(get_db),
                    settings: Settings = Depends(get_settings)):
    try:
        with db.begin():
            info = _authorize(db, request, settings)
            # Concurrent writes serialize; last committed full replacement wins.
            row = db.scalar(select(SecurityDemoConfig).where(SecurityDemoConfig.id == 1)
                            .with_for_update().execution_options(populate_existing=True))
            if row is None:
                raise SecurityPolicyUnavailable('Configuration missing')
            before = {'enabled': row.enabled, 'demo_timers': {name: getattr(row, name) for name in SecurityTimers.model_fields}}
            after = data.model_dump()
            if before != after:
                row.enabled = data.enabled
                for name, value in after['demo_timers'].items():
                    setattr(row, name, value)
                if before['enabled'] != after['enabled']:
                    event_type = 'ADMIN_DEMO_MODE_ENABLED' if data.enabled else 'ADMIN_DEMO_MODE_DISABLED'
                else:
                    event_type = 'ADMIN_DEMO_TIMERS_UPDATED'
                db.add(ActivityLog(event_type=event_type, user_id=info.user_id,
                                   details={'before': before, 'after': after}))
                db.flush()
            return read_security_policy(db, settings)
    except (SQLAlchemyError, SecurityPolicyUnavailable, ValueError):
        raise _unavailable() from None
