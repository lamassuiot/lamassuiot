package ca

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

// legacyEnforcement is the 3.8 crypto_enforcement block the older tests were written with.
type legacyEnforcement struct {
	AllowRSA   bool
	RSASizes   []int
	AllowECDSA bool
	ECDSASizes []int
}

// legacyCryptoProfile creates, in the suite's KMS, the crypto profile the migration would make of e, and returns its id.
func legacyCryptoProfile(t *testing.T, e legacyEnforcement) *string {
	t.Helper()
	rules := []models.AlgorithmRule{}
	if e.AllowRSA {
		rules = append(rules, models.AlgorithmRule{Algorithm: "RSA", Sizes: e.RSASizes})
	}
	if e.AllowECDSA {
		rules = append(rules, models.AlgorithmRule{Algorithm: "ECDSA", Sizes: e.ECDSASizes})
	}
	return cryptoProfile(t, rules)
}

// cryptoProfile creates a crypto profile with rules in the suite's KMS and returns its id.
func cryptoProfile(t *testing.T, rules []models.AlgorithmRule) *string {
	t.Helper()
	p, err := serverTest.KMS.Service.CreateCryptoProfile(context.Background(), services.CreateCryptoProfileInput{
		Name: "test-" + uuid.NewString(), AllowedAlgorithms: rules})
	require.NoError(t, err)
	return &p.ID
}
