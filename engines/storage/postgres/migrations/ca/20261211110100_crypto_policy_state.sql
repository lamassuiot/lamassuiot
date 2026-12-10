-- The hash of the system crypto policy the CA last applied to the crypto marks of its certificates and CAs.

-- +goose Up
CREATE TABLE crypto_policy_state (
    id          smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    policy_hash text NOT NULL,
    baseline    text NOT NULL,
    applied_at  timestamptz NOT NULL
);

-- +goose Down
DROP TABLE crypto_policy_state;
