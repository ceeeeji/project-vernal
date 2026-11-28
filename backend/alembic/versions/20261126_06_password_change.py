"""Bind signed-in password-change OTPs to their initiating session."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID
revision = '20261126_06'
down_revision = '20261126_05'
branch_labels = None
depends_on = None

def upgrade():
    # Older Vernal migrations applied the naming convention twice. Recognize
    # the verified legacy name and the canonical one, but never drop unrelated checks.
    known = {'ck_otp_challenges_ck_otp_challenges_purpose_allowed', 'ck_otp_challenges_purpose_allowed'}
    checks = [c['name'] for c in sa.inspect(op.get_bind()).get_check_constraints('otp_challenges') if c['name'] in known]
    if len(checks) != 1:
        raise RuntimeError('Unexpected OTP purpose constraint; inspect the existing schema before migrating.')
    op.add_column('otp_challenges', sa.Column('bound_session_id', UUID(as_uuid=True), nullable=True))
    op.drop_constraint(op.f(checks[0]), 'otp_challenges', type_='check')
    op.create_check_constraint(op.f('ck_otp_challenges_purpose_allowed'), 'otp_challenges', "purpose IN ('registration', 'login', 'password_reset', 'password_change')")
    op.create_check_constraint(op.f('ck_otp_challenges_change_session_binding'), 'otp_challenges', "(purpose = 'password_change') = (bound_session_id IS NOT NULL)")

def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM otp_challenges WHERE purpose = 'password_change' LIMIT 1")).first():
        raise RuntimeError('Password-change challenges exist; restore a pre-upgrade backup instead.')
    op.drop_constraint(op.f('ck_otp_challenges_change_session_binding'), 'otp_challenges', type_='check')
    op.drop_constraint(op.f('ck_otp_challenges_purpose_allowed'), 'otp_challenges', type_='check')
    op.create_check_constraint(op.f('ck_otp_challenges_purpose_allowed'), 'otp_challenges', "purpose IN ('registration', 'login', 'password_reset')")
    op.drop_column('otp_challenges', 'bound_session_id')
