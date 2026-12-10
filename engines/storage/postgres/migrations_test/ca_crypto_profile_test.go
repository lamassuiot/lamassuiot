package migrationstest

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	kmsCryptoProfilesVersion   = int64(20261211100000)
	caIssuanceCryptoProfileVer = int64(20261211110000)
)

type seedProfile struct {
	id, name                   string
	enabled, allowRSA, allowEC bool
	rsaSizes, ecSizes          any // string, or nil for NULL
}

func (w *c2World) issuanceProfile(p seedProfile) {
	w.t.Helper()
	require.NoError(w.t, w.db["ca"].Exec(`INSERT INTO issuance_profiles (id, name, validity_type, crypto_enforcement_enabled,
		crypto_enforcement_allow_rsa_keys, crypto_enforcement_allowed_rsa_key_sizes, crypto_enforcement_allow_ecdsa_keys,
		crypto_enforcement_allowed_ecdsa_key_sizes) VALUES (?, ?, 'Duration', ?, ?, ?, ?, ?)`,
		p.id, p.name, p.enabled, p.allowRSA, p.rsaSizes, p.allowEC, p.ecSizes).Error)
}

type migratedProfile struct {
	name  string
	rules []map[string]any
}

// profileOf returns the crypto profile an issuance profile references after the migration, or nil.
func (w *c2World) profileOf(issuanceID string) *migratedProfile {
	w.t.Helper()
	var row struct {
		Name  *string
		Rules *string
	}
	require.NoError(w.t, w.db["ca"].Raw(`SELECT cp.name AS name, cp.allowed_algorithms::text AS rules
		FROM issuance_profiles ip LEFT JOIN kms.crypto_profiles cp ON cp.id = ip.crypto_profile_id WHERE ip.id = ?`, issuanceID).Scan(&row).Error)
	if row.Name == nil {
		return nil
	}
	out := &migratedProfile{name: *row.Name}
	require.NoError(w.t, json.Unmarshal([]byte(*row.Rules), &out.rules))
	return out
}

func TestIssuanceProfileCryptoProfileMigration(t *testing.T) {
	w, cleanup := newC2World(t)
	defer func() { _ = cleanup() }()
	require.NoError(t, w.upTo("kms", kmsCryptoProfilesVersion))
	require.NoError(t, w.upTo("ca", caKeyObjectVersion))

	w.issuanceProfile(seedProfile{id: "11111111-aaaa", name: "sized", enabled: true, allowRSA: true, rsaSizes: "[2048,4096]", allowEC: false, ecSizes: "{}"})
	w.issuanceProfile(seedProfile{id: "22222222-bbbb", name: "any", enabled: true, allowRSA: true, rsaSizes: "{}", allowEC: true, ecSizes: nil})
	w.issuanceProfile(seedProfile{id: "33333333-cccc", name: "no-rsa-size", enabled: true, allowRSA: true, rsaSizes: "[]", allowEC: true, ecSizes: "null"})
	w.issuanceProfile(seedProfile{id: "44444444-dddd", name: "off", enabled: false, allowRSA: true, rsaSizes: "[2048]", allowEC: true, ecSizes: ""})
	w.issuanceProfile(seedProfile{id: "55555555-eeee", name: "iot", enabled: true, allowRSA: false, rsaSizes: "{}", allowEC: true, ecSizes: "[384]"})
	w.issuanceProfile(seedProfile{id: "66666666-ffff", name: "iot", enabled: true, allowRSA: false, rsaSizes: "{}", allowEC: true, ecSizes: ""})

	require.NoError(t, w.upTo("ca", caIssuanceCryptoProfileVer))

	p := w.profileOf("11111111-aaaa")
	require.NotNil(t, p)
	assert.Equal(t, "sized (migrated)", p.name)
	assert.Equal(t, []map[string]any{{"algorithm": "RSA", "sizes": []any{2048.0, 4096.0}}}, p.rules)

	p = w.profileOf("22222222-bbbb")
	require.NotNil(t, p)
	assert.Equal(t, []map[string]any{{"algorithm": "RSA"}, {"algorithm": "ECDSA"}}, p.rules)

	p = w.profileOf("33333333-cccc")
	require.NotNil(t, p)
	assert.Equal(t, []map[string]any{{"algorithm": "ECDSA"}}, p.rules, "'[]' allows no RSA size; 'null' any ECDSA")

	assert.Nil(t, w.profileOf("44444444-dddd"), "enforcement off: no profile")

	first, second := w.profileOf("55555555-eeee"), w.profileOf("66666666-ffff")
	require.NotNil(t, first)
	require.NotNil(t, second)
	assert.ElementsMatch(t, []string{"iot (migrated)", "iot (migrated 66666666)"}, []string{first.name, second.name})
	assert.Equal(t, []map[string]any{{"algorithm": "ECDSA", "sizes": []any{384.0}}}, first.rules)

	var cols int64
	require.NoError(t, w.db["ca"].Raw(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'ca'
		AND table_name = 'issuance_profiles' AND column_name LIKE 'crypto_enforcement%'`).Scan(&cols).Error)
	assert.Zero(t, cols, "the crypto_enforcement columns are dropped")

	var refID string
	require.NoError(t, w.db["ca"].Raw(`SELECT crypto_profile_id FROM issuance_profiles WHERE id = '11111111-aaaa'`).Scan(&refID).Error)
	assert.ErrorContains(t, w.db["kms"].Exec(`DELETE FROM kms.crypto_profiles WHERE id = ?`, refID).Error, "foreign key")

	require.NoError(t, w.upTo("ca", int64(20261211110100)))
	require.NoError(t, w.db["ca"].Exec(`INSERT INTO crypto_policy_state (policy_hash, baseline, applied_at) VALUES ('h', 'v4', now())`).Error)
	assert.Error(t, w.db["ca"].Exec(`INSERT INTO crypto_policy_state (id, policy_hash, baseline, applied_at) VALUES (2, 'h', 'v4', now())`).Error)
}

func TestIssuanceProfileCryptoProfileMigrationRefusesGarbage(t *testing.T) {
	w, cleanup := newC2World(t)
	defer func() { _ = cleanup() }()
	require.NoError(t, w.upTo("kms", kmsCryptoProfilesVersion))
	require.NoError(t, w.upTo("ca", caKeyObjectVersion))
	w.issuanceProfile(seedProfile{id: "77777777-gggg", name: "broken", enabled: true, allowRSA: true, rsaSizes: "garbage", allowEC: false, ecSizes: "{}"})
	err := w.upTo("ca", caIssuanceCryptoProfileVer)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "77777777-gggg")
}

func TestIssuanceProfileCryptoProfileMigrationNeedsKMS(t *testing.T) {
	w, cleanup := newC2World(t)
	defer func() { _ = cleanup() }()
	require.NoError(t, w.upTo("kms", int64(20261210100000)))
	require.NoError(t, w.upTo("ca", caKeyObjectVersion))
	err := w.upTo("ca", caIssuanceCryptoProfileVer)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "migrate the kms schema before the ca schema")
}
