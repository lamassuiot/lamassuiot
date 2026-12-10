package kms

import (
	"context"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCryptoProfileCRUDOverHTTP(t *testing.T) {
	kms, err := StartKMSServiceTestServer(t)
	require.NoError(t, err)
	sdk := kms.HttpKMSSDK
	ctx := context.Background()

	p, err := sdk.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "iot", Description: "devices",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 384}}})
	require.NoError(t, err)
	assert.NotEmpty(t, p.ID)
	assert.Empty(t, p.BlockedRules, "the test KMS has no system restriction")

	_, err = sdk.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "iot"})
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNameExists), "duplicate name: %v", err)

	_, err = sdk.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "bad",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "DSA"}}})
	assert.True(t, errors.Is(err, errs.ErrInvalidCryptoRule), "invalid rule: %v", err)

	got, err := sdk.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: p.ID})
	require.NoError(t, err)
	assert.Equal(t, "devices", got.Description)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 384}}, got.AllowedAlgorithms)

	u, err := sdk.UpdateCryptoProfile(ctx, services.UpdateCryptoProfileInput{ID: p.ID, Name: "iot",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "RSA", Sizes: []int{3072, 4096}}}})
	require.NoError(t, err)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "RSA", Sizes: []int{3072, 4096}}}, u.AllowedAlgorithms)

	var names []string
	_, err = sdk.GetCryptoProfiles(ctx, services.GetCryptoProfilesInput{ListInput: resources.ListInput[models.CryptoProfile]{
		ExhaustiveRun: true, QueryParameters: &resources.QueryParameters{},
		ApplyFunc: func(p models.CryptoProfile) { names = append(names, p.Name) }}})
	require.NoError(t, err)
	assert.Equal(t, []string{"iot"}, names)

	require.NoError(t, sdk.DeleteCryptoProfile(ctx, services.DeleteCryptoProfileInput{ID: p.ID}))
	_, err = sdk.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: p.ID})
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNotFound), "deleted: %v", err)
}

func TestCryptoProfileBlockedRulesUnderStrictPolicy(t *testing.T) {
	kms := startStrictKMS(t)
	p, err := kms.HttpKMSSDK.CreateCryptoProfile(context.Background(), services.CreateCryptoProfileInput{Name: "legacy",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "RSA"}, {Algorithm: "ECDSA", MinSize: 384}}})
	require.NoError(t, err)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "RSA"}}, p.BlockedRules)
}
