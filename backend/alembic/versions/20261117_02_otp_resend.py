"""Track OTP resend events for a rolling per-account rate limit.

Revision ID: 20261117_02
Revises: 20261117_01
"""
from alembic import op
import sqlalchemy as sa

revision = "20261117_02"
down_revision = "20261117_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "otp_challenges",
        sa.Column(
            "is_resend",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.create_index(
        "ix_otp_challenges_user_created",
        "otp_challenges",
        ["user_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_otp_challenges_user_created", table_name="otp_challenges")
    op.drop_column("otp_challenges", "is_resend")
