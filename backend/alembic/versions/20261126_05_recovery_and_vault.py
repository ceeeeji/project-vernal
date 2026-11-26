"""Recovery requests, encrypted vault note, append-only activity logs."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID
revision = '20261126_05'
down_revision = '20261126_04'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('recovery_requests',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('user_id', UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=True),
        sa.Column('username_typed', sa.String(255), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('consumed_at', sa.DateTime(timezone=True)))
    op.create_index('ix_recovery_requests_user_id', 'recovery_requests', ['user_id'])
    op.create_table('vault_notes',
        sa.Column('user_id', UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('ciphertext', sa.String(6000), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False))
    op.execute("""CREATE FUNCTION vernal_reject_log_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'Activity log is append-only'; END; $$""")
    op.execute("""CREATE TRIGGER vernal_activity_log_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
      ON activity_logs FOR EACH STATEMENT EXECUTE FUNCTION vernal_reject_log_mutation()""")


def downgrade():
    op.execute('DROP TRIGGER vernal_activity_log_immutable ON activity_logs')
    op.execute('DROP FUNCTION vernal_reject_log_mutation()')
    op.drop_table('vault_notes')
    op.drop_index('ix_recovery_requests_user_id', table_name='recovery_requests')
    op.drop_table('recovery_requests')
