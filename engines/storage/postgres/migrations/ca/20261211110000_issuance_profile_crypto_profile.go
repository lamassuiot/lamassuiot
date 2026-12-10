package ca

import (
	"context"
	"database/sql"
	"fmt"

	mhelper "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/migrations/helpers"
	"github.com/pressly/goose/v3"
)

// Register20261211110000IssuanceProfileCryptoProfile registers the migration that replaces the crypto_enforcement block
// of the issuance profiles with a reference to a crypto profile of the kms schema.
func Register20261211110000IssuanceProfileCryptoProfile() {
	goose.AddMigrationContext(upIssuanceProfileCryptoProfile, downIssuanceProfileCryptoProfile)
}

func upIssuanceProfileCryptoProfile(ctx context.Context, tx *sql.Tx) error {
	if err := mhelper.RequireKMSCryptoProfiles(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE issuance_profiles ADD COLUMN crypto_profile_id text NULL
		REFERENCES kms.crypto_profiles(id) ON DELETE RESTRICT`); err != nil {
		return err
	}

	type legacy struct {
		id, name             string
		allowRSA, allowECDSA bool
		rsaSizes, ecdsaSizes sql.NullString
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, name, crypto_enforcement_allow_rsa_keys, crypto_enforcement_allowed_rsa_key_sizes,
		crypto_enforcement_allow_ecdsa_keys, crypto_enforcement_allowed_ecdsa_key_sizes
		FROM issuance_profiles WHERE crypto_enforcement_enabled ORDER BY id`)
	if err != nil {
		return err
	}
	var profiles []legacy
	for rows.Next() {
		var p legacy
		if err := rows.Scan(&p.id, &p.name, &p.allowRSA, &p.rsaSizes, &p.allowECDSA, &p.ecdsaSizes); err != nil {
			rows.Close()
			return err
		}
		profiles = append(profiles, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	for _, p := range profiles {
		rules, err := mhelper.LegacyCryptoRules(p.allowRSA, p.rsaSizes, p.allowECDSA, p.ecdsaSizes)
		if err != nil {
			return fmt.Errorf("issuance profile %s: %w", p.id, err)
		}
		profileID, err := mhelper.InsertMigratedCryptoProfile(ctx, tx, p.name, p.id, "Migrated from issuance profile "+p.id, rules)
		if err != nil {
			return fmt.Errorf("issuance profile %s: %w", p.id, err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE issuance_profiles SET crypto_profile_id = $1 WHERE id = $2`, profileID, p.id); err != nil {
			return err
		}
	}

	_, err = tx.ExecContext(ctx, `ALTER TABLE issuance_profiles
		DROP COLUMN crypto_enforcement_enabled,
		DROP COLUMN crypto_enforcement_allow_rsa_keys,
		DROP COLUMN crypto_enforcement_allowed_rsa_key_sizes,
		DROP COLUMN crypto_enforcement_allow_ecdsa_keys,
		DROP COLUMN crypto_enforcement_allowed_ecdsa_key_sizes`)
	return err
}

// downIssuanceProfileCryptoProfile restores the 3.8 columns with their defaults; the rules are not restored.
func downIssuanceProfileCryptoProfile(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `ALTER TABLE issuance_profiles
		ADD COLUMN crypto_enforcement_enabled boolean NOT NULL DEFAULT false,
		ADD COLUMN crypto_enforcement_allow_rsa_keys boolean NOT NULL DEFAULT true,
		ADD COLUMN crypto_enforcement_allowed_rsa_key_sizes text DEFAULT '{}',
		ADD COLUMN crypto_enforcement_allow_ecdsa_keys boolean NOT NULL DEFAULT true,
		ADD COLUMN crypto_enforcement_allowed_ecdsa_key_sizes text DEFAULT '{}',
		DROP COLUMN crypto_profile_id`)
	return err
}
