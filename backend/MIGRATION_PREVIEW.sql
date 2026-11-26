BEGIN;

-- Running upgrade 20261126_04 -> 20261126_05

CREATE TABLE recovery_requests (
    id UUID NOT NULL, 
    user_id UUID, 
    username_typed VARCHAR(255) NOT NULL, 
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    consumed_at TIMESTAMP WITH TIME ZONE, 
    CONSTRAINT pk_recovery_requests PRIMARY KEY (id), 
    CONSTRAINT fk_recovery_requests_user_id_users FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX ix_recovery_requests_user_id ON recovery_requests (user_id);

CREATE TABLE vault_notes (
    user_id UUID NOT NULL, 
    ciphertext VARCHAR(6000) NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    CONSTRAINT pk_vault_notes PRIMARY KEY (user_id), 
    CONSTRAINT fk_vault_notes_user_id_users FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE FUNCTION vernal_reject_log_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'Activity log is append-only'; END; $$;

CREATE TRIGGER vernal_activity_log_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
      ON activity_logs FOR EACH STATEMENT EXECUTE FUNCTION vernal_reject_log_mutation();

UPDATE alembic_version SET version_num='20261126_05' WHERE alembic_version.version_num = '20261126_04';

COMMIT;

