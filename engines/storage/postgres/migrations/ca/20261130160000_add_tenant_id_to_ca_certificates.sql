-- +goose Up
-- +goose StatementBegin
ALTER TABLE ca_certificates ADD COLUMN tenant_id text;
ALTER TABLE certificates ADD COLUMN tenant_id text;
ALTER TABLE issuance_profiles ADD COLUMN tenant_id text;

UPDATE ca_certificates
SET tenant_id = '00000000-0000-0000-0000-000000000002'
WHERE tenant_id IS NULL;
UPDATE certificates
SET tenant_id = '00000000-0000-0000-0000-000000000002'
WHERE tenant_id IS NULL;
UPDATE issuance_profiles
SET tenant_id = '00000000-0000-0000-0000-000000000002'
WHERE tenant_id IS NULL;

DROP VIEW IF EXISTS certificates_view;

CREATE VIEW certificates_view AS
SELECT c.*, COALESCE(k.has_private_key, false) AS has_private_key
FROM certificates c
LEFT JOIN kms.kms_keys k
  ON k.engine_id = c.engine_id AND k.key_id = c.key_id;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP VIEW IF EXISTS certificates_view;

ALTER TABLE issuance_profiles DROP COLUMN tenant_id;
ALTER TABLE certificates DROP COLUMN tenant_id;
ALTER TABLE ca_certificates DROP COLUMN tenant_id;

CREATE VIEW certificates_view AS
SELECT c.*, COALESCE(k.has_private_key, false) AS has_private_key
FROM certificates c
LEFT JOIN kms.kms_keys k
  ON k.engine_id = c.engine_id AND k.key_id = c.key_id;
-- +goose StatementEnd
