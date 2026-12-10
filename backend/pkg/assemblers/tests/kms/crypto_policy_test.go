package kms

import (
	"context"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startStrictKMS starts a KMS whose system crypto policy is the factory default.
func startStrictKMS(t *testing.T) *tests.KMSTestServer {
	t.Helper()
	strict := keypolicy.DefaultRestricted()
	server, err := tests.TestServiceBuilder{}.WithDatabase("kms", "ca").
		WithKMSCryptoPolicy(config.CryptoPolicy{RestrictedAlgorithms: &strict}).Build(t)
	require.NoError(t, err)
	return server.KMS
}

func TestCryptoPolicyRefusesRestrictedKeyOverREST(t *testing.T) {
	kms := startStrictKMS(t)
	ctx := context.Background()

	_, err := kms.HttpKMSSDK.CreateKey(ctx, services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "weak"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "SDK error: %v", err)
	assert.Equal(t, "crypto policy violation: RSA 2048 is restricted by the system crypto policy (RSA below 3072)", err.Error())

	_, err = kms.HttpKMSSDK.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "weak-ec"})
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "SDK error: %v", err)

	policy, err := kms.HttpKMSSDK.GetCryptoPolicy(ctx)
	require.NoError(t, err)
	assert.Equal(t, keypolicy.DefaultRestricted(), policy.RestrictedAlgorithms)
	assert.Equal(t, keypolicy.Hash(keypolicy.DefaultRestricted()), policy.Hash)
	assert.Equal(t, "v4", policy.Baseline)
}

func TestCryptoProfileOnCreateKeyOverHTTP(t *testing.T) {
	kms, err := StartKMSServiceTestServer(t)
	require.NoError(t, err)
	ctx := context.Background()
	p, err := kms.HttpKMSSDK.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "p384",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 384}}})
	require.NoError(t, err)

	_, err = kms.HttpKMSSDK.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "weak", CryptoProfileID: p.ID})
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "profile refusal: %v", err)
	assert.Contains(t, err.Error(), "crypto profile p384")

	key, err := kms.HttpKMSSDK.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 384, Name: "fit", CryptoProfileID: p.ID})
	require.NoError(t, err)
	assert.Equal(t, 384, key.Size)

	_, err = kms.HttpKMSSDK.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 384, Name: "x", CryptoProfileID: "missing"})
	assert.True(t, errors.Is(err, errs.ErrValidateBadRequest), "unknown profile is a 400: %v", err)
}
