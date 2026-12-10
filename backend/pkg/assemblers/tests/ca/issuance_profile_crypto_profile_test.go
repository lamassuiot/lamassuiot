package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssuanceProfileReferencesACryptoProfile(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	ctx := context.Background()
	profileID := cryptoProfile(t, []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 384}})

	ip, err := serverTest.CA.HttpCASDK.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{Profile: models.IssuanceProfile{
		Name: "iot", Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}, CryptoProfileID: profileID}})
	require.NoError(t, err)
	require.NotNil(t, ip.CryptoProfileID)
	assert.Equal(t, *profileID, *ip.CryptoProfileID)

	got, err := serverTest.CA.HttpCASDK.GetIssuanceProfileByID(ctx, services.GetIssuanceProfileByIDInput{ProfileID: ip.ID})
	require.NoError(t, err)
	require.NotNil(t, got.CryptoProfileID)
	assert.Equal(t, *profileID, *got.CryptoProfileID)

	missing := "missing"
	_, err = serverTest.CA.HttpCASDK.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{Profile: models.IssuanceProfile{
		Name: "bad", Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}, CryptoProfileID: &missing}})
	assert.True(t, errors.Is(err, errs.ErrValidateBadRequest), "unknown crypto profile: %v", err)

	err = serverTest.KMS.HttpKMSSDK.DeleteCryptoProfile(ctx, services.DeleteCryptoProfileInput{ID: *profileID})
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileInUse), "a referenced crypto profile cannot be deleted: %v", err)
}

// A client that still sends the 3.8 crypto_enforcement block is served: the block is ignored.
func TestIssuanceProfileIgnoresLegacyCryptoEnforcement(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	body := []byte(`{"name":"legacy","validity":{"type":"Duration","duration":"1h"},
		"crypto_enforcement":{"enabled":true,"allow_rsa_keys":false,"allow_ecdsa_keys":true,"allowed_ecdsa_key_sizes":[384]}}`)
	resp, err := tests.NewTestHTTPClient().Post(serverTest.CA.HttpServerURL+"/v1/profiles", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var out map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	assert.NotContains(t, out, "crypto_enforcement")
	assert.Nil(t, out["crypto_profile_id"])
}
