"""Vernal's security tables (revised registration proposal). No vault tables.

The API must enforce user-input validation, exactly three distinct security
questions, OTP/lockout rules and authorization in later phases. Models by
themselves do not implement those security behaviors.
"""
import uuid
from datetime import date, datetime

from sqlalchemy import (
    BigInteger, Boolean, CheckConstraint, Date, DateTime, ForeignKey, Index,
    Integer, MetaData, String, UniqueConstraint, func, text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin')", name="role_allowed"),
        Index("ux_users_username_ci", func.lower(text("username")), unique=True),
        Index("ux_users_email_ci", func.lower(text("email")), unique=True),
    )

    # Internal account identifier; not a user-entered ID Number.
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(20), nullable=False)
    email: Mapped[str] = mapped_column(String(100), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    first_name: Mapped[str] = mapped_column(String(50), nullable=False)
    family_name: Mapped[str] = mapped_column(String(50), nullable=False)
    middle_initial: Mapped[str | None] = mapped_column(String(1), nullable=True)
    birthdate: Mapped[date] = mapped_column(Date, nullable=False)
    role: Mapped[str] = mapped_column(String(10), nullable=False, server_default=text("'user'"))
    privacy_notice_version: Mapped[str] = mapped_column(String(30), nullable=False)
    privacy_consented_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AuthenticationAnswer(Base):
    __tablename__ = "authentication_answers"
    __table_args__ = (
        UniqueConstraint("user_id", "question_number", name="uq_answer_user_question"),
        CheckConstraint("question_number BETWEEN 1 AND 8", name="question_range"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    question_number: Mapped[int] = mapped_column(Integer, nullable=False)
    answer_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class OtpChallenge(Base):
    __tablename__ = "otp_challenges"
    __table_args__ = (
        CheckConstraint("purpose IN ('registration', 'login', 'password_reset', 'password_change')", name="purpose_allowed"),
        CheckConstraint("failed_attempts BETWEEN 0 AND 3", name="attempt_range"),
        CheckConstraint("(purpose = 'password_change') = (bound_session_id IS NOT NULL)", name="change_session_binding"),
        Index("ix_otp_challenges_user_created", "user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(20), nullable=False)
    bound_session_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    code_digest: Mapped[str] = mapped_column(String(128), nullable=False)  # HASHED, never plaintext
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    is_resend: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    superseded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AccountSecurityState(Base):
    __tablename__ = "account_security_states"
    __table_args__ = (
        CheckConstraint("consecutive_failures >= 0", name="nonnegative_failures"),
        CheckConstraint("lockout_tier BETWEEN 0 AND 3", name="tier_range"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    lockout_tier: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class IpBlock(Base):
    __tablename__ = "ip_blocks"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(INET, nullable=False, index=True)
    blocked_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False)
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class SecuritySession(Base):
    __tablename__ = "security_sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_digest: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_activity_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    idle_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PasswordHistory(Base):
    __tablename__ = "password_history"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class PasswordResetGrant(Base):
    __tablename__ = "password_reset_grants"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_digest: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ActivityLog(Base):
    __tablename__ = "activity_logs"
    __table_args__ = (
        Index("ix_activity_logs_created_event", "created_at", "event_type"),
        Index("ix_activity_logs_ip_created", "ip_address", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    username_typed: Mapped[str | None] = mapped_column(String(255))  # EXACT input for failed-login log, escaped at render
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    ip_address: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(String(1024))
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class SecurityFlag(Base):
    __tablename__ = "security_flags"
    __table_args__ = (
        UniqueConstraint("pattern", "target", "flag_date", name="uq_security_flag_daily"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    pattern: Mapped[str] = mapped_column(String(50), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    flag_date: Mapped[date] = mapped_column(Date, nullable=False)  # computed using Asia/Manila
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class SecurityDemoConfig(Base):
    """Singleton development-only policy; normal durations remain in code."""
    __tablename__ = "security_demo_config"
    __table_args__ = (
        CheckConstraint("id = 1", name="singleton"),
        CheckConstraint("otp_expiration_seconds BETWEEN 1 AND 3600", name="otp_expiration_seconds_range"),
        CheckConstraint("otp_resend_cooldown_seconds BETWEEN 1 AND 3600", name="otp_resend_cooldown_seconds_range"),
        CheckConstraint("otp_resend_window_seconds BETWEEN 1 AND 3600", name="otp_resend_window_seconds_range"),
        CheckConstraint("lockout_tier1_seconds BETWEEN 1 AND 3600", name="lockout_tier1_seconds_range"),
        CheckConstraint("lockout_tier2_seconds BETWEEN 1 AND 3600", name="lockout_tier2_seconds_range"),
        CheckConstraint("lockout_tier3_seconds BETWEEN 1 AND 3600", name="lockout_tier3_seconds_range"),
        CheckConstraint("ip_failure_window_seconds BETWEEN 1 AND 3600", name="ip_failure_window_seconds_range"),
        CheckConstraint("ip_block_seconds BETWEEN 1 AND 3600", name="ip_block_seconds_range"),
        CheckConstraint("session_idle_seconds BETWEEN 1 AND 3600", name="session_idle_seconds_range"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    otp_expiration_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    otp_resend_cooldown_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    otp_resend_window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    lockout_tier1_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    lockout_tier2_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    lockout_tier3_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    ip_failure_window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    ip_block_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))
    session_idle_seconds: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("10"))


class RecoveryRequest(Base):
    __tablename__ = 'recovery_requests'
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), index=True)
    username_typed: Mapped[str] = mapped_column(String(255), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class VaultNote(Base):
    __tablename__ = 'vault_notes'
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey('users.id', ondelete='CASCADE'), primary_key=True)
    ciphertext: Mapped[str] = mapped_column(String(6000), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
