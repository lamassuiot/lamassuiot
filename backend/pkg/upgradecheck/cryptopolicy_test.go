package upgradecheck

import (
	"context"
	"testing"

	bconfig "github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/require"
)

func runCryptoPolicyCheck(t *testing.T, f *fixture, policy bconfig.CryptoPolicy) map[string][]string {
	t.Helper()
	return problemsByCheck(t, RunChecks(context.Background(), f.env, []Check{CryptoPolicyCheck(policy)}))
}

func TestCryptoPolicyCheckIsAWarning(t *testing.T) {
	require.True(t, CryptoPolicyCheck(bconfig.CryptoPolicy{}).Warning)
}

func TestCryptoPolicyCheckListsRestrictedCAsAndProfiles(t *testing.T) {
	f := newFixture(t)
	f.certCN("c-a", "Plant Root", "fs") // P-256
	f.ca("ca-a", "c-a", "2020-01-01")
	f.exec(`INSERT INTO ca.issuance_profiles (id, name, validity_type, crypto_enforcement_enabled, crypto_enforcement_allow_rsa_keys,
		crypto_enforcement_allowed_rsa_key_sizes, crypto_enforcement_allow_ecdsa_keys, crypto_enforcement_allowed_ecdsa_key_sizes)
		VALUES ('ip-1', 'devices', 'Duration', true, false, '{}', true, '[256,384]'),
		       ('ip-2', 'servers', 'Duration', true, false, '{}', true, '[384]'),
		       ('ip-3', 'open', 'Duration', false, true, '{}', true, '{}')`)

	got := runCryptoPolicyCheck(t, f, bconfig.CryptoPolicy{})
	require.Equal(t, map[string][]string{cryptoPolicyCheckName: {
		"CA ca-a (CN=Plant Root): ECDSA 256 is restricted by the system crypto policy (ECDSA below 384): it can no longer be reissued; relax crypto_policy.restricted_algorithms or move it to a new key",
		"issuance profile ip-1 (devices) allows ECDSA 256, 384, which the system crypto policy (ECDSA below 384) partly restricts: certificates for those keys will be refused; relax crypto_policy.restricted_algorithms or tighten the profile",
	}}, got)

	none := []models.AlgorithmRule{}
	require.Empty(t, runCryptoPolicyCheck(t, f, bconfig.CryptoPolicy{RestrictedAlgorithms: &none}))
}
