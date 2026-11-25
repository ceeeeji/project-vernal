"""Switch proposed registration to internal UUID accounts; remove ID/address fields.

Revision ID: 20261118_03
Revises: 20261117_02

Safety: refuses to run if users already exist, because changing historical
account identifiers requires a separately audited data-preserving migration.
It does not delete activity log records, sessions, or security events.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20261118_03"
down_revision = "20261117_02"
branch_labels = None
depends_on = None

REFERENCING_TABLES = {
    "authentication_answers": "CASCADE",
    "otp_challenges": "CASCADE",
    "account_security_states": "CASCADE",
    "security_sessions": "CASCADE",
    "password_history": "CASCADE",
    "password_reset_grants": "CASCADE",
    "activity_logs": "SET NULL",
}

REMOVED_USER_FIELDS = (
    "middle_name", "name_extension", "street", "barangay",
    "municipality_city", "province", "country", "zip_code",
)


def upgrade():
    # The new registration contract is not instructor-approved yet. The
    # backend has never completed live registration; refuse to rewrite
    # existing account references if any accounts do exist.
    op.execute("""
        DO $$
        BEGIN
          IF EXISTS (SELECT 1 FROM users LIMIT 1) THEN
            RAISE EXCEPTION 'Cannot migrate users with existing accounts. Stop and create a data-preserving UUID backfill plan.';
          END IF;
        END $$;
    """)

    # Drop only foreign-key constraints, never child tables or audit rows.
    for table in REFERENCING_TABLES:
        op.drop_constraint(
            f"fk_{table}_user_id_users", table, type_="foreignkey"
        )

    op.add_column(
        "users", sa.Column("id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.alter_column("users", "id", nullable=False,
                    existing_type=postgresql.UUID(as_uuid=True))
    op.drop_constraint("pk_users", "users", type_="primary")
    op.drop_constraint(op.f("ck_users_ck_users_id_number_format"), "users", type_="check")
    op.drop_column("users", "id_number")
    op.create_primary_key("pk_users", "users", ["id"])

    # All non-null child user_ids are impossible with an empty users table
    # under the existing FKs. Anonymous activity log records have NULL IDs
    # and survive the migration unchanged.
    for table in REFERENCING_TABLES:
        op.alter_column(
            table, "user_id",
            existing_type=sa.String(9),
            type_=postgresql.UUID(as_uuid=True),
            existing_nullable=(table == "activity_logs"),
            postgresql_using="NULL::uuid",
        )
        op.create_foreign_key(
            f"fk_{table}_user_id_users",
            table, "users", ["user_id"], ["id"],
            ondelete=REFERENCING_TABLES[table],
        )

    for field in REMOVED_USER_FIELDS:
        op.drop_column("users", field)


def downgrade():
    # Do not silently discard or fabricate UUID account references.
    raise RuntimeError(
        "Downgrade not supported: reverting UUID account identifiers would "
        "require a separately reviewed migration."
    )
