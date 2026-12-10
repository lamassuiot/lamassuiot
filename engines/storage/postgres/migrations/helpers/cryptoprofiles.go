package helpers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// CryptoRule is the JSON form of models.AlgorithmRule (the migration does not depend on the models package).
type CryptoRule struct {
	Algorithm string `json:"algorithm"`
	Sizes     []int  `json:"sizes,omitempty"`
}

// LegacySizesRule turns a 3.8 crypto_enforcement size column into a rule for alg: NULL, ”, '{}' (the column default)
// and 'null' mean any size; '[]' means no size, so no rule; a JSON array of sizes is kept as is.
func LegacySizesRule(alg string, raw sql.NullString) (*CryptoRule, error) {
	text := strings.TrimSpace(raw.String)
	if !raw.Valid || text == "" || text == "{}" || text == "null" {
		return &CryptoRule{Algorithm: alg}, nil
	}
	var sizes []int
	if err := json.Unmarshal([]byte(text), &sizes); err != nil {
		return nil, fmt.Errorf("allowed %s key sizes %q are not a JSON array of integers", alg, text)
	}
	if len(sizes) == 0 {
		return nil, nil
	}
	return &CryptoRule{Algorithm: alg, Sizes: sizes}, nil
}

// LegacyCryptoRules converts a 3.8 crypto_enforcement block to the rules of a crypto profile.
func LegacyCryptoRules(allowRSA bool, rsaSizes sql.NullString, allowECDSA bool, ecdsaSizes sql.NullString) ([]CryptoRule, error) {
	rules := []CryptoRule{}
	for _, f := range []struct {
		alg   string
		allow bool
		sizes sql.NullString
	}{{"RSA", allowRSA, rsaSizes}, {"ECDSA", allowECDSA, ecdsaSizes}} {
		if !f.allow {
			continue
		}
		r, err := LegacySizesRule(f.alg, f.sizes)
		if err != nil {
			return nil, err
		}
		if r != nil {
			rules = append(rules, *r)
		}
	}
	return rules, nil
}

// InsertMigratedCryptoProfile stores rules as a crypto profile named "<name> (migrated)" (see freeMigratedName for a
// taken name) and returns its id. Profiles created by a migration publish no events.
func InsertMigratedCryptoProfile(ctx context.Context, tx *sql.Tx, name, sourceID, description string, rules []CryptoRule) (string, error) {
	candidate, err := freeMigratedName(ctx, tx, name, sourceID)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(rules)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `INSERT INTO kms.crypto_profiles (id, name, description, allowed_algorithms, created_at, updated_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $5)`, id, candidate, description, string(body), now); err != nil {
		return "", fmt.Errorf("could not create crypto profile %q: %w", candidate, err)
	}
	return id, nil
}

// RequireKMSCryptoProfiles aborts when the kms schema has no crypto_profiles table yet.
func RequireKMSCryptoProfiles(ctx context.Context, tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('kms.crypto_profiles') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("kms schema not migrated: kms.crypto_profiles does not exist; migrate the kms schema before the ca schema")
	}
	return nil
}

// JSONSizesRule turns the sizes of an inline 3.8 crypto_enforcement block (JSON) into a rule for alg: absent or null
// mean any size; an empty list means no size, so no rule.
func JSONSizesRule(alg string, sizes any) (*CryptoRule, error) {
	if sizes == nil {
		return &CryptoRule{Algorithm: alg}, nil
	}
	list, ok := sizes.([]any)
	if !ok {
		return nil, fmt.Errorf("allowed %s key sizes %v are not a list", alg, sizes)
	}
	if len(list) == 0 {
		return nil, nil
	}
	out := make([]int, 0, len(list))
	for _, v := range list {
		f, ok := v.(float64)
		if !ok || f != float64(int(f)) {
			return nil, fmt.Errorf("allowed %s key size %v is not an integer", alg, v)
		}
		out = append(out, int(f))
	}
	return &CryptoRule{Algorithm: alg, Sizes: out}, nil
}

// freeMigratedName returns the first free name among "<name> (migrated)", "<name> (migrated <first 8 characters of
// sourceID>)", "<name> (migrated <sourceID>)" and then "<name> (migrated <sourceID>-2)", "-3"…: ids chosen by users
// can share a prefix, so a single fallback is not enough to keep the migration from aborting.
func freeMigratedName(ctx context.Context, tx *sql.Tx, name, sourceID string) (string, error) {
	short := sourceID
	if len(short) > 8 {
		short = short[:8]
	}
	candidates := []string{name + " (migrated)", fmt.Sprintf("%s (migrated %s)", name, short), fmt.Sprintf("%s (migrated %s)", name, sourceID)}
	for i := 0; ; i++ {
		var candidate string
		if i < len(candidates) {
			candidate = candidates[i]
		} else {
			candidate = fmt.Sprintf("%s (migrated %s-%d)", name, sourceID, i-len(candidates)+2)
		}
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kms.crypto_profiles WHERE name = $1)`, candidate).Scan(&taken); err != nil {
			return "", err
		}
		if !taken {
			return candidate, nil
		}
	}
}
