package vaultkv2

import (
	"crypto/x509"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	vconfig "github.com/lamassuiot/lamassuiot/v4/engines/crypto/vaultkv2/config"
	keyvaultkv2_test "github.com/lamassuiot/lamassuiot/v4/engines/crypto/vaultkv2/docker"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testGetEngineConfig(t *testing.T, engine cryptoengines.CryptoEngine) {
	config := engine.GetEngineConfig()

	assert.Equal(t, models.VaultKV2, config.Type)
	assert.Equal(t, models.SL1, config.SecurityLevel)
	assert.Equal(t, "Hashicorp", config.Provider)
	assert.Equal(t, "Key Value - V2", config.Name)
	assert.Empty(t, config.Metadata)

	expectedKeyTypes := []models.SupportedKeyTypeInfo{
		{
			Type: models.KeyType(x509.RSA),
			Sizes: []int{
				2048,
				3072,
				4096,
			},
		},
		{
			Type: models.KeyType(x509.ECDSA),
			Sizes: []int{
				224,
				256,
				384,
				521,
			},
		},
	}
	assert.Equal(t, expectedKeyTypes, config.SupportedKeyTypes)
}

func TestVaultCryptoEngine(t *testing.T) {
	beforeEach, engine, err := prepareVaultkv2CryptoEngine(t)
	if err != nil {
		t.Fatal(err)
	}

	table := []struct {
		name     string
		function func(t *testing.T, engine cryptoengines.CryptoEngine)
	}{
		{"CreateECDSAPrivateKey", cryptoengines.SharedTestCreateECDSAPrivateKey},
		{"CreateRSAPrivateKey", cryptoengines.SharedTestCreateRSAPrivateKey},
		{"SignRSA_PSS", cryptoengines.SharedTestRSAPSSSignature},
		{"SignRSA_PKCS1v1_5", cryptoengines.SharedTestRSAPKCS1v15Signature},
		{"SignECDSA", cryptoengines.SharedTestECDSASignature},
		{"DeleteKey", cryptoengines.SharedTestDeleteKey},
		{"GetPrivateKeyByID", cryptoengines.SharedGetKey},
		{"GetPrivateKeyByIDNotFound", cryptoengines.SharedGetKeyNotFound},
		{"ListPrivateKeyIDs", cryptoengines.SharedListKeys},
		{"RenameKey", cryptoengines.SharedRenameKey},
	}

	// The same engine, through the Backend contract it implements natively (N1).
	for _, bt := range append(append(cryptoengines.SharedBackendTests(), cryptoengines.SharedNativeBackendTests()...), cryptoengines.SharedSymmetricBackendTests(kmip.ModeCBC, kmip.ModeECB)...) {
		table = append(table, struct {
			name     string
			function func(t *testing.T, engine cryptoengines.CryptoEngine)
		}{"Backend/" + bt.Name, func(t *testing.T, engine cryptoengines.CryptoEngine) {
			backend, ok := engine.(cryptoengines.Backend)
			require.True(t, ok, "the Vault KV2 engine implements Backend natively")
			bt.Fn(t, backend)
		}})
	}

	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			beforeEach()
			tt.function(t, engine)
		})
	}

}

func prepareVaultkv2CryptoEngine(t *testing.T) (func() error, cryptoengines.CryptoEngine, error) {
	beforeEachCleanup, vaultConfig, _, err := runVault(t)
	if err != nil {
		return nil, nil, err
	}

	engine, err := newTestEngine(*vaultConfig)
	if err != nil {
		return nil, nil, err
	}

	return beforeEachCleanup, engine, nil
}

// runVault starts a Vault container for the test and returns the cleanup to run before each test, the engine
// configuration (an AppRole allowed to read, create, delete and list under the mount) and the root token.
func runVault(t *testing.T) (func() error, *vconfig.HashicorpVaultSDK, string, error) {
	beforeEachCleanup, vCleanup, vaultConfig, rootToken, err := keyvaultkv2_test.RunHashicorpVaultDocker(false)
	t.Cleanup(func() {
		if vCleanup != nil {
			_ = vCleanup()
		}
	})
	return beforeEachCleanup, vaultConfig, rootToken, err
}

func newTestEngine(conf vconfig.HashicorpVaultSDK) (cryptoengines.CryptoEngine, error) {
	return NewVaultKV2Engine(logrus.New().WithField("test", "VaultKV2"), config.CryptoEngineConfigAdapter[vconfig.HashicorpVaultSDK]{
		ID:       "dockertest-hcpvault-kvv2",
		Metadata: make(map[string]any),
		Type:     config.HashicorpVaultProvider,
		Config:   conf,
	})
}
