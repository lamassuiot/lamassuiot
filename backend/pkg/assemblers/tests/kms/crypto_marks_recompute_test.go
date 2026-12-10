package kms

import (
	"context"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A KMS that starts with a stricter policy than the last one recomputes the marks of the keys it already holds.
func TestRecomputeMarksKeysAfterAPolicyChange(t *testing.T) {
	server, err := tests.TestServiceBuilder{}.WithDatabase("kms", "ca").Build(t)
	require.NoError(t, err)
	ctx := context.Background()

	key, err := server.KMS.Service.CreateKey(ctx, services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "legacy"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"compliant": true}, key.Metadata[models.CryptoMarkSystemCompliantKey])

	strict := keypolicy.DefaultRestricted()
	engines := *server.CryptoEngines
	engines.Policy = config.CryptoPolicy{RestrictedAlgorithms: &strict,
		Recompute: config.CryptoMarksRecompute{BatchSize: 1, Pause: time.Millisecond}}
	restarted, err := tests.BuildKMSTestServer(server.Storage, &engines, server.EventBus, false, false)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		k, err := restarted.Service.GetKey(ctx, services.GetKeyInput{Identifier: key.ID})
		if err != nil {
			return false
		}
		m, _ := k.Metadata[models.CryptoMarkSystemCompliantKey].(map[string]any)
		return m["compliant"] == false && m["violates"] == "RSA below 3072"
	}, 20*time.Second, 200*time.Millisecond)
}
