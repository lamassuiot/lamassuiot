-- KMIP C3: lifecycle states and the CA guard.
--
-- managed_objects.state only takes the KMIP 2.1 state names (§11.55). kms.key_in_use(ids) tells whether a CA still needs
-- a key: a CA certificate that is neither REVOKED nor EXPIRED (a NULL status holds), or ACTIVE CRL settings (the final CRL of the CA is not
-- issued yet), referencing any of ids. The KMS refuses to deactivate, revoke or destroy such a key.
--
-- The function is SECURITY DEFINER so that the KMS needs no privilege on the ca and va schemas: it runs with those of
-- its owner, the user that migrates kms, which needs SELECT on ca.certificates and va.crl_settings (see the README of
-- goose-lamassu). Its search_path is fixed and the tables are schema-qualified, so a caller's objects cannot stand in
-- for them. Tables of schemas not migrated yet are skipped.
--
-- A destroyed object no longer holds its material (§6.1.15): the same key material may be stored again in its engine,
-- under a new object, so the uniqueness of (engine_id, engine_key_id) and (digest, engine_id) only counts objects that are
-- not Destroyed. DestroyedCompromised objects still count: compromised material must not come back.

-- +goose Up
ALTER TABLE managed_objects ADD CONSTRAINT managed_objects_state
	CHECK (state IN ('PreActive', 'Active', 'Deactivated', 'Compromised', 'Destroyed', 'DestroyedCompromised'));

ALTER TABLE managed_objects DROP CONSTRAINT managed_objects_engine_key;
CREATE UNIQUE INDEX managed_objects_engine_key ON managed_objects (engine_id, engine_key_id)
	WHERE state <> 'Destroyed';
DROP INDEX managed_objects_digest_engine_idx;
CREATE UNIQUE INDEX managed_objects_digest_engine_idx ON managed_objects (digest, engine_id)
	WHERE engine_id IS NOT NULL AND state <> 'Destroyed';

-- +goose StatementBegin
CREATE FUNCTION kms.key_in_use(ids text[]) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = kms, pg_temp
AS $$
DECLARE
	holder text;
BEGIN
	IF to_regclass('ca.certificates') IS NOT NULL THEN
		SELECT 'certificate ' || c.serial_number INTO holder
		FROM ca.certificates c
		WHERE c.is_ca IS TRUE AND c.key_id = ANY (ids) AND COALESCE(c.status, '') NOT IN ('REVOKED', 'EXPIRED')
		ORDER BY c.serial_number
		LIMIT 1;
		IF holder IS NOT NULL THEN
			RETURN holder;
		END IF;
	END IF;
	IF to_regclass('va.crl_settings') IS NOT NULL THEN
		SELECT 'CRL settings of CA ' || s.ca_id INTO holder
		FROM va.crl_settings s
		WHERE s.signer_key_id = ANY (ids) AND s.status = 'ACTIVE'
		ORDER BY s.ca_id
		LIMIT 1;
	END IF;
	RETURN holder;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Fails while a destroyed object and a live one share an engine reference or a digest in one engine.
DROP FUNCTION kms.key_in_use(text[]);
DROP INDEX managed_objects_digest_engine_idx;
CREATE UNIQUE INDEX managed_objects_digest_engine_idx ON managed_objects (digest, engine_id) WHERE engine_id IS NOT NULL;
DROP INDEX managed_objects_engine_key;
ALTER TABLE managed_objects ADD CONSTRAINT managed_objects_engine_key UNIQUE (engine_id, engine_key_id);
ALTER TABLE managed_objects DROP CONSTRAINT managed_objects_state;
