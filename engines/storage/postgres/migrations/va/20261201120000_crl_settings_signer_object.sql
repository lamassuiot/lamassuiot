-- C2: the CRL signer references the KMS key by its managed object id; signer_engine_id goes. The migration runs as
-- the user that migrates va, which needs EXECUTE on kms.convert_pending_keys(), SELECT on kms.legacy_key_ids and
-- SELECT, REFERENCES on kms.managed_objects.

-- +goose Up
-- +goose StatementBegin
DO $$
DECLARE
	orphan record;
BEGIN
	IF to_regprocedure('kms.convert_pending_keys()') IS NULL THEN
		RAISE EXCEPTION 'kms schema not migrated: kms.convert_pending_keys() does not exist; migrate the kms schema before the va schema';
	END IF;
	PERFORM kms.convert_pending_keys();

	ALTER TABLE crl_settings DROP CONSTRAINT IF EXISTS crl_settings_signer_key_fk;
	ALTER TABLE crl_settings DROP CONSTRAINT IF EXISTS crl_settings_signer_by_status;
	DROP INDEX IF EXISTS crl_settings_signer_key_idx;

	SELECT s.ca_id, s.signer_engine_id, s.signer_key_id INTO orphan
	FROM crl_settings s
	WHERE s.signer_key_id IS NOT NULL
	  AND NOT EXISTS (SELECT 1 FROM kms.legacy_key_ids l WHERE l.engine_id = s.signer_engine_id AND l.key_id = s.signer_key_id
	                  AND l.object_id IS NOT NULL)
	ORDER BY s.ca_id
	LIMIT 1;
	IF FOUND THEN
		RAISE EXCEPTION 'CRL settings of CA % reference key % of engine %, which the kms conversion does not know or whose key was deleted',
			orphan.ca_id, orphan.signer_key_id, orphan.signer_engine_id;
	END IF;

	UPDATE crl_settings s SET signer_key_id = l.object_id
	FROM kms.legacy_key_ids l
	WHERE l.engine_id = s.signer_engine_id AND l.key_id = s.signer_key_id;

	ALTER TABLE crl_settings DROP COLUMN signer_engine_id;
	ALTER TABLE crl_settings ADD CONSTRAINT crl_settings_signer_by_status CHECK (
		   (status = 'ACTIVE' AND signer_serial_number IS NOT NULL AND signer_key_id IS NOT NULL)
		OR (status = 'FINAL' AND signer_serial_number IS NOT NULL AND signer_key_id IS NULL)
		OR (status = 'ARCHIVED' AND signer_serial_number IS NULL AND signer_key_id IS NULL));
	ALTER TABLE crl_settings ADD CONSTRAINT crl_settings_signer_key_fk
		FOREIGN KEY (signer_key_id) REFERENCES kms.managed_objects (id) ON DELETE RESTRICT;
	CREATE INDEX crl_settings_signer_key_idx ON crl_settings (signer_key_id);
END $$;
-- +goose StatementEnd

-- +goose Down
-- BREAKING: not reversible (signer_engine_id is gone); restore from backup to go back.
