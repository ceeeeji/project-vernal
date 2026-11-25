"""Initial security-only schema. No password vault tables.

Revision ID: 20261117_01
Revises:
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20261117_01"
down_revision = None
branch_labels = None
depends_on = None

NOW = sa.text("now()")
EMPTY_JSON = sa.text("'{}'::jsonb")


def upgrade():
    op.create_table(
        "users",
        sa.Column("id_number", sa.String(9), primary_key=True),
        sa.Column("username", sa.String(20), nullable=False),
        sa.Column("email", sa.String(100), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("first_name", sa.String(50), nullable=False),
        sa.Column("middle_name", sa.String(50)),
        sa.Column("family_name", sa.String(50), nullable=False),
        sa.Column("name_extension", sa.String(50)),
        sa.Column("birthdate", sa.Date(), nullable=False),
        sa.Column("street", sa.String(50), nullable=False),
        sa.Column("barangay", sa.String(50), nullable=False),
        sa.Column("municipality_city", sa.String(50), nullable=False),
        sa.Column("province", sa.String(50), nullable=False),
        sa.Column("country", sa.String(50), nullable=False),
        sa.Column("zip_code", sa.String(4), nullable=False),
        sa.Column("role", sa.String(10), nullable=False, server_default=sa.text("'user'")),
        sa.Column("privacy_notice_version", sa.String(30), nullable=False),
        sa.Column("privacy_consented_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.CheckConstraint("id_number ~ '^[0-9]{4}-[0-9]{4}$'", name="ck_users_id_number_format"),
        sa.CheckConstraint("role IN ('user', 'admin')", name="ck_users_role_allowed"),
    )
    op.create_index("ux_users_username_ci", "users", [sa.text("lower(username)")], unique=True)
    op.create_index("ux_users_email_ci", "users", [sa.text("lower(email)")], unique=True)

    op.create_table(
        "authentication_answers",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("user_id", sa.String(9), sa.ForeignKey("users.id_number", ondelete="CASCADE"), nullable=False),
        sa.Column("question_number", sa.Integer(), nullable=False),
        sa.Column("answer_hash", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.UniqueConstraint("user_id", "question_number", name="uq_answer_user_question"),
        sa.CheckConstraint("question_number BETWEEN 1 AND 8", name="ck_authentication_answers_question_range"),
    )
    op.create_index("ix_authentication_answers_user_id", "authentication_answers", ["user_id"])

    op.create_table(
        "otp_challenges",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", sa.String(9), sa.ForeignKey("users.id_number", ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.String(20), nullable=False),
        sa.Column("code_digest", sa.String(128), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        sa.Column("superseded_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("purpose IN ('registration', 'login', 'password_reset')", name="ck_otp_challenges_purpose_allowed"),
        sa.CheckConstraint("failed_attempts BETWEEN 0 AND 3", name="ck_otp_challenges_attempt_range"),
    )
    op.create_index("ix_otp_challenges_user_id", "otp_challenges", ["user_id"])

    op.create_table(
        "account_security_states",
        sa.Column("user_id", sa.String(9), sa.ForeignKey("users.id_number", ondelete="CASCADE"), primary_key=True),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("lockout_tier", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("locked_until", sa.DateTime(timezone=True)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.CheckConstraint("consecutive_failures >= 0", name="ck_account_security_states_nonnegative_failures"),
        sa.CheckConstraint("lockout_tier BETWEEN 0 AND 3", name="ck_account_security_states_tier_range"),
    )

    op.create_table(
        "ip_blocks",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("ip_address", postgresql.INET(), nullable=False),
        sa.Column("blocked_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("failure_count", sa.Integer(), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
    )
    op.create_index("ix_ip_blocks_ip_address", "ip_blocks", ["ip_address"])

    op.create_table(
        "security_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", sa.String(9), sa.ForeignKey("users.id_number", ondelete="CASCADE"), nullable=False),
        sa.Column("token_digest", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.Column("last_activity_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("idle_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_security_sessions_user_id", "security_sessions", ["user_id"])

    op.create_table(
        "password_history",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("user_id", sa.String(9), sa.ForeignKey("users.id_number", ondelete="CASCADE"), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
    )
    op.create_index("ix_password_history_user_id", "password_history", ["user_id"])

    op.create_table(
        "password_reset_grants",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", sa.String(9), sa.ForeignKey("users.id_number", ondelete="CASCADE"), nullable=False),
        sa.Column("token_digest", sa.String(64), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
    )
    op.create_index("ix_password_reset_grants_user_id", "password_reset_grants", ["user_id"])

    op.create_table(
        "activity_logs",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("event_type", sa.String(50), nullable=False),
        sa.Column("username_typed", sa.String(255)),
        sa.Column("user_id", sa.String(9), sa.ForeignKey("users.id_number", ondelete="SET NULL")),
        sa.Column("ip_address", postgresql.INET()),
        sa.Column("user_agent", sa.String(1024)),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default=EMPTY_JSON),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
    )
    op.create_index("ix_activity_logs_created_event", "activity_logs", ["created_at", "event_type"])
    op.create_index("ix_activity_logs_ip_created", "activity_logs", ["ip_address", "created_at"])

    # Defense in depth: even an accidental UPDATE/DELETE/TRUNCATE through
    # application code should fail. The owner role could remove this trigger;
    # use a separate migration-owner/runtime-role arrangement in production.
    op.execute("""
        CREATE FUNCTION reject_activity_log_changes() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'activity_logs are append-only';
        END;
        $$;
    """)
    op.execute("""
        CREATE TRIGGER activity_logs_no_update_delete
        BEFORE UPDATE OR DELETE ON activity_logs
        FOR EACH ROW EXECUTE FUNCTION reject_activity_log_changes();
    """)
    op.execute("""
        CREATE TRIGGER activity_logs_no_truncate
        BEFORE TRUNCATE ON activity_logs
        FOR EACH STATEMENT EXECUTE FUNCTION reject_activity_log_changes();
    """)

    op.create_table(
        "security_flags",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("pattern", sa.String(50), nullable=False),
        sa.Column("target", sa.String(255), nullable=False),
        sa.Column("flag_date", sa.Date(), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default=EMPTY_JSON),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.UniqueConstraint("pattern", "target", "flag_date", name="uq_security_flag_daily"),
    )


def downgrade():
    # WARNING: Downgrade intentionally destroys these security tables/data.
    op.drop_table("security_flags")
    op.execute("DROP TRIGGER activity_logs_no_truncate ON activity_logs")
    op.execute("DROP TRIGGER activity_logs_no_update_delete ON activity_logs")
    op.execute("DROP FUNCTION reject_activity_log_changes()")
    op.drop_table("activity_logs")
    op.drop_table("password_reset_grants")
    op.drop_table("password_history")
    op.drop_table("security_sessions")
    op.drop_table("ip_blocks")
    op.drop_table("account_security_states")
    op.drop_table("otp_challenges")
    op.drop_table("authentication_answers")
    op.drop_table("users")
