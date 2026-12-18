package assemblers

import (
	"context"
	"crypto/elliptic"
	"testing"

	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/filesystem"
	"github.com/stretchr/testify/require"
)

func TestKeyMigrationIgnoresKEMKeys(t *testing.T) {
	ctx := context.Background()
	logger := helpers.SetupLogger(cconfig.Info, "Test", "Migration")

	ce, err := filesystem.NewFilesystemPEMEngine(logger, cconfig.CryptoEngineConfigAdapter[filesystem.FilesystemEngineConfig]{
		ID:     "fs",
		Type:   cconfig.FilesystemProvider,
		Config: filesystem.FilesystemEngineConfig{StorageDirectory: t.TempDir()},
	})
	require.NoError(t, err)

	signerID, _, err := ce.CreateECDSAPrivateKey(ctx, elliptic.P256())
	require.NoError(t, err)
	kemID, _, err := ce.CreateMLKEMDecapsulationKey(ctx, 768)
	require.NoError(t, err)

	engine := &lservices.Engine{Service: ce}
	require.NoError(t, migrateKeysToV2Format(ctx, logger, engine, "fs"))

	_, err = ce.GetPrivateKeyByID(ctx, signerID)
	require.NoError(t, err)
	_, err = ce.GetDecapsulationKeyByID(ctx, kemID)
	require.NoError(t, err)
}
