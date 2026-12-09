package kms

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An AES key created over REST starts Active, as every REST key does (C4 D8).
func TestRESTCreateAESStartsActive(t *testing.T) {
	kmsTest, err := StartKMSServiceTestServer(t)
	require.NoError(t, err)

	key, err := kmsTest.HttpKMSSDK.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "AES", Size: 128, Name: "aes-rest"})
	require.NoError(t, err)
	assert.Equal(t, "Active", key.State)
	assert.Equal(t, "SymmetricKey", key.ObjectType)
	assert.Equal(t, "AES", key.Algorithm)
	assert.Empty(t, key.PublicKey)

	engines, err := kmsTest.HttpKMSSDK.GetCryptoEngineProvider(context.Background())
	require.NoError(t, err)
	var listed bool
	for _, e := range engines {
		for _, kt := range e.SupportedKeyTypes {
			listed = listed || kt.Type == models.KeyTypeAES
		}
	}
	assert.True(t, listed, "an engine over a secret store lists AES")

	stats, err := kmsTest.HttpKMSSDK.GetKeyStats(context.Background(), services.GetKeyStatsInput{})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, stats.KeysDistributionPerAlgorithm["AES"], 1, "the per-algorithm counts include AES")
}
