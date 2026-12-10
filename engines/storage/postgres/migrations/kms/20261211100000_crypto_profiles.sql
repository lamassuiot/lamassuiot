-- System crypto policy: crypto profiles and the policy state.
--
-- crypto_profiles holds the named allow-lists that key creation and issuance profiles use (the ca schema references
-- them). crypto_policy_state is a singleton row with the hash of the system policy the KMS last applied to the crypto
-- marks of its keys, so the startup routine recomputes them only when the policy or the baseline changes.

-- +goose Up
CREATE TABLE crypto_profiles (
    id                 text PRIMARY KEY,
    name               text NOT NULL UNIQUE,
    description        text NOT NULL DEFAULT '',
    allowed_algorithms jsonb NOT NULL DEFAULT '[]',
    created_at         timestamptz NOT NULL,
    updated_at         timestamptz NOT NULL
);

CREATE TABLE crypto_policy_state (
    id          smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    policy_hash text NOT NULL,
    baseline    text NOT NULL,
    applied_at  timestamptz NOT NULL
);

-- +goose Down
DROP TABLE crypto_policy_state;
DROP TABLE crypto_profiles;
