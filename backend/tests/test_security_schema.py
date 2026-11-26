"""Pure metadata checks. No live database or secrets required."""
from sqlalchemy.dialects import postgresql

from app.models import Base, User, ActivityLog, SecurityFlag, AuthenticationAnswer


REQUIRED = {
    "users", "authentication_answers", "otp_challenges",
    "account_security_states", "ip_blocks", "security_sessions",
    "password_history", "password_reset_grants", "activity_logs",
    "security_flags", "security_demo_config", "recovery_requests", "vault_notes",
}


def test_expected_security_and_vault_tables():
    assert set(Base.metadata.tables) == REQUIRED


def test_primary_key_is_internal_uuid():
    pk_columns = [c.name for c in User.__table__.primary_key.columns]
    assert pk_columns == ["id"]
    assert "id_number" not in User.__table__.c
    assert "street" not in User.__table__.c
    assert "birthdate" in User.__table__.c


def test_usernames_emails_case_insensitively_unique():
    indexes = {i.name: i for i in User.__table__.indexes}
    assert indexes["ux_users_username_ci"].unique
    assert indexes["ux_users_email_ci"].unique


def test_security_answers_are_hashes_only():
    assert "answer_hash" in AuthenticationAnswer.__table__.c
    assert "answer" not in AuthenticationAnswer.__table__.c


def test_activity_log_has_no_mutation_timestamp():
    assert "updated_at" not in ActivityLog.__table__.c
    assert "details" in ActivityLog.__table__.c


def test_security_flags_daily_dedup_constraint():
    assert any(
        getattr(c, "name", None) == "uq_security_flag_daily"
        for c in SecurityFlag.__table__.constraints
    )


def test_postgres_schema_compiles():
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            column.type.compile(dialect=postgresql.dialect())


def test_all_account_foreign_keys_reference_internal_uuid():
    from app.models import User
    assert User.__table__.c.id.type.compile(dialect=postgresql.dialect()) == "UUID"
    for table in Base.metadata.tables.values():
        for fk in table.foreign_key_constraints:
            assert all(e.column.table.name == "users" and e.column.name == "id"
                       for e in fk.elements)
