"""Immutable per-operation timer snapshots and development-only configuration."""
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import SecurityDemoConfig


class SecurityTimers(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    otp_expiration_seconds: int = Field(default=300, ge=1, le=3600)
    otp_resend_cooldown_seconds: int = Field(default=60, ge=1, le=3600)
    otp_resend_window_seconds: int = Field(default=900, ge=1, le=3600)
    lockout_tier1_seconds: int = Field(default=15, ge=1, le=3600)
    lockout_tier2_seconds: int = Field(default=30, ge=1, le=3600)
    lockout_tier3_seconds: int = Field(default=60, ge=1, le=3600)
    ip_failure_window_seconds: int = Field(default=600, ge=1, le=3600)
    ip_block_seconds: int = Field(default=600, ge=1, le=3600)
    session_idle_seconds: int = Field(default=900, ge=1, le=3600)


NORMAL_TIMERS = SecurityTimers()
DEMO_DEFAULT_TIMERS = SecurityTimers(**{name: 10 for name in SecurityTimers.model_fields})


class SecurityPolicySnapshot(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    available: bool
    enabled: bool
    timers: SecurityTimers
    demo_timers: SecurityTimers


class SecurityPolicyUnavailable(RuntimeError):
    """Missing singleton; require migration rather than infer a demo policy."""


def demo_allowed(settings: Settings) -> bool:
    return settings.app_env.strip().lower() == "development" and settings.allow_security_demo_mode


def read_security_policy(db: Session, settings: Settings) -> SecurityPolicySnapshot:
    """Read a fresh snapshot; the normal path does not access the demo table.

    No in-process global caching, no side effects, no commits. Call within
    the transaction that will use this policy. Production always uses normal.
    """
    if not demo_allowed(settings):
        return SecurityPolicySnapshot(available=False, enabled=False,
                                      timers=NORMAL_TIMERS, demo_timers=DEMO_DEFAULT_TIMERS)
    row = db.scalar(select(SecurityDemoConfig).where(SecurityDemoConfig.id == 1)
                    .execution_options(populate_existing=True))
    if row is None:
        raise SecurityPolicyUnavailable("Security configuration unavailable; check migration")
    demo = SecurityTimers(**{name: getattr(row, name) for name in SecurityTimers.model_fields})
    return SecurityPolicySnapshot(available=True, enabled=row.enabled,
                                  timers=demo if row.enabled else NORMAL_TIMERS,
                                  demo_timers=demo)
