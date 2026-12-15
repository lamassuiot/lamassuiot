-- +goose Up
-- +goose StatementBegin
CREATE TABLE IF NOT EXISTS tenant_principals (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     VARCHAR(255) NOT NULL,
    principal_id  VARCHAR(255) NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    associated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    associated_by VARCHAR(255),
    UNIQUE (tenant_id, principal_id)
);
CREATE INDEX IF NOT EXISTS idx_tp_tenant    ON tenant_principals(tenant_id);
CREATE INDEX IF NOT EXISTS idx_tp_principal ON tenant_principals(principal_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS tenant_principals;
-- +goose StatementEnd