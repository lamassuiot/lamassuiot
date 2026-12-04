-- C2: certificates reference the KMS key by its managed object id (KMIP Unique Identifier) instead of
-- (engine_id, key_id). Keys written to kms.kms_keys since the kms migration (ca-to-kms-migration, ca/20261030120000)
-- are converted first. The migration runs as the user that migrates ca, which needs EXECUTE on
-- kms.convert_pending_keys(), SELECT on kms.legacy_key_ids and SELECT, REFERENCES on kms.managed_objects.

-- +goose Up
-- +goose StatementBegin
DO $$
DECLARE
	orphan record;
BEGIN
	IF to_regprocedure('kms.convert_pending_keys()') IS NULL THEN
		RAISE EXCEPTION 'kms schema not migrated: kms.convert_pending_keys() does not exist; migrate the kms schema before the ca schema';
	END IF;
	PERFORM kms.convert_pending_keys();

	DROP VIEW IF EXISTS certificates_view;
	ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_key_fk;
	ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_key_engine_required;

	SELECT c.serial_number, c.engine_id, c.key_id INTO orphan
	FROM certificates c
	WHERE c.key_id IS NOT NULL
	  AND NOT EXISTS (SELECT 1 FROM kms.legacy_key_ids l WHERE l.engine_id = c.engine_id AND l.key_id = c.key_id
	                  AND l.object_id IS NOT NULL)
	ORDER BY c.serial_number
	LIMIT 1;
	IF FOUND THEN
		RAISE EXCEPTION 'certificate % references key % of engine %, which the kms conversion does not know or whose key was deleted: register or unlink the key before migrating',
			orphan.serial_number, orphan.key_id, orphan.engine_id;
	END IF;

	UPDATE certificates c SET key_id = l.object_id
	FROM kms.legacy_key_ids l
	WHERE l.engine_id = c.engine_id AND l.key_id = c.key_id;

	ALTER TABLE certificates ADD CONSTRAINT certificates_key_fk
		FOREIGN KEY (key_id) REFERENCES kms.managed_objects (id) ON DELETE RESTRICT;
	DROP INDEX IF EXISTS certificates_key_idx;
	CREATE INDEX certificates_key_idx ON certificates (key_id) WHERE key_id IS NOT NULL;

	-- has_private_key: the key is a private object, or a public object linked to one (a completed pair)
	CREATE VIEW certificates_view AS
	SELECT c.*,
	       COALESCE(o.object_type = 'PrivateKey', false)
	       OR EXISTS (SELECT 1 FROM kms.object_links l WHERE l.object_id = c.key_id AND l.link_type = 'PrivateKeyLink')
	       AS has_private_key
	FROM certificates c
	LEFT JOIN kms.managed_objects o ON o.id = c.key_id;
END $$;
-- +goose StatementEnd

-- +goose Down
-- BREAKING: not reversible (the old (engine_id, key_id) references are gone); restore from backup to go back.
