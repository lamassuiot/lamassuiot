-- +goose Up
-- +goose StatementBegin
ALTER TABLE kms_keys DROP CONSTRAINT kms_keys_digest_engine_key;
ALTER TABLE kms_keys ADD CONSTRAINT kms_keys_digest_engine_key UNIQUE (tenant_id, digest, engine_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
DECLARE duplicates int;
BEGIN
    SELECT count(*) INTO duplicates FROM (
        SELECT digest, engine_id FROM kms_keys GROUP BY digest, engine_id HAVING count(*) > 1
    ) d;
    IF duplicates > 0 THEN
        RAISE EXCEPTION 'cannot revert the digest constraint to (digest, engine_id): % key(s) are held by more than one tenant', duplicates;
    END IF;
END $$;

ALTER TABLE kms_keys DROP CONSTRAINT kms_keys_digest_engine_key;
ALTER TABLE kms_keys ADD CONSTRAINT kms_keys_digest_engine_key UNIQUE (digest, engine_id);
-- +goose StatementEnd