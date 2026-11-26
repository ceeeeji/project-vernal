"""Add disabled, singleton security demonstration settings. No existing rows changed.

Revision ID: 20261126_04
Revises: 20261118_03
"""
from alembic import op
import sqlalchemy as sa

revision = "20261126_04"
down_revision = "20261118_03"
branch_labels = None
depends_on = None


def upgrade():
    table = op.create_table(
        "security_demo_config",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("otp_expiration_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("otp_resend_cooldown_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("otp_resend_window_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("lockout_tier1_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("lockout_tier2_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("lockout_tier3_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("ip_failure_window_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("ip_block_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.Column("session_idle_seconds", sa.Integer(), nullable=False, server_default=sa.text("10")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_demo_config")),
        sa.CheckConstraint("id = 1", name=op.f("ck_security_demo_config_singleton")),
        sa.CheckConstraint("otp_expiration_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_otp_expiration_seconds_range")),
        sa.CheckConstraint("otp_resend_cooldown_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_otp_resend_cooldown_seconds_range")),
        sa.CheckConstraint("otp_resend_window_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_otp_resend_window_seconds_range")),
        sa.CheckConstraint("lockout_tier1_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_lockout_tier1_seconds_range")),
        sa.CheckConstraint("lockout_tier2_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_lockout_tier2_seconds_range")),
        sa.CheckConstraint("lockout_tier3_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_lockout_tier3_seconds_range")),
        sa.CheckConstraint("ip_failure_window_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_ip_failure_window_seconds_range")),
        sa.CheckConstraint("ip_block_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_ip_block_seconds_range")),
        sa.CheckConstraint("session_idle_seconds BETWEEN 1 AND 3600", name=op.f("ck_security_demo_config_session_idle_seconds_range")),
    )
    op.bulk_insert(table, [{"id": 1, "enabled": False}])


def downgrade():
    op.drop_table("security_demo_config")
