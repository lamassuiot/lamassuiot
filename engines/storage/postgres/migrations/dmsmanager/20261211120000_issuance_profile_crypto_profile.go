package dmsmanager

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	mhelper "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/migrations/helpers"
	"github.com/pressly/goose/v3"
)

// Register20261211120000IssuanceProfileCryptoProfile registers the migration that turns the crypto_enforcement block of
// each DMS's inline issuance profile into a crypto profile of the kms schema.
func Register20261211120000IssuanceProfileCryptoProfile() {
	goose.AddMigrationContext(upIssuanceProfileCryptoProfile, downIssuanceProfileCryptoProfile)
}

// upIssuanceProfileCryptoProfile converts every inline crypto_enforcement block with enforcement on into a crypto
// profile named "<DMS name> issuance profile (migrated)" and references it from crypto_profile_id. Every inline block
// is removed, on or off. An absent allow flag is false, as 3.8 decoded it.
func upIssuanceProfileCryptoProfile(ctx context.Context, tx *sql.Tx) error {
	if err := mhelper.RequireKMSCryptoProfiles(ctx, tx); err != nil {
		return err
	}
	type dmsRow struct {
		id, name, settings string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(name, ''), settings::text FROM dms WHERE settings IS NOT NULL ORDER BY id`)
	if err != nil {
		return err
	}
	var all []dmsRow
	for rows.Next() {
		var r dmsRow
		if err := rows.Scan(&r.id, &r.name, &r.settings); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	for _, r := range all {
		var settings map[string]any
		if err := json.Unmarshal([]byte(r.settings), &settings); err != nil {
			return fmt.Errorf("dms %s: invalid settings: %w", r.id, err)
		}
		profile, ok := settings["issuance_profile"].(map[string]any)
		if !ok {
			continue
		}
		block, hasBlock := profile["crypto_enforcement"].(map[string]any)
		delete(profile, "crypto_enforcement")
		if hasBlock && block["enabled"] == true {
			rules := []mhelper.CryptoRule{}
			for _, f := range []struct{ alg, allow, sizes string }{
				{"RSA", "allow_rsa_keys", "allowed_rsa_key_sizes"},
				{"ECDSA", "allow_ecdsa_keys", "allowed_ecdsa_key_sizes"},
			} {
				if block[f.allow] != true {
					continue
				}
				rule, err := mhelper.JSONSizesRule(f.alg, block[f.sizes])
				if err != nil {
					return fmt.Errorf("dms %s: %w", r.id, err)
				}
				if rule != nil {
					rules = append(rules, *rule)
				}
			}
			profileID, err := mhelper.InsertMigratedCryptoProfile(ctx, tx, r.name+" issuance profile", r.id,
				"Migrated from the issuance profile of DMS "+r.id, rules)
			if err != nil {
				return fmt.Errorf("dms %s: %w", r.id, err)
			}
			profile["crypto_profile_id"] = profileID
		} else if !hasBlock {
			continue
		}
		out, err := json.Marshal(settings)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dms SET settings = $1 WHERE id = $2`, string(out), r.id); err != nil {
			return err
		}
	}
	return nil
}

// downIssuanceProfileCryptoProfile leaves the settings as they are: the crypto profiles are not turned back into inline
// blocks.
func downIssuanceProfileCryptoProfile(ctx context.Context, tx *sql.Tx) error {
	return nil
}
