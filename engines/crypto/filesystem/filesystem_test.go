package filesystem

import (
	"os"
	"testing"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
)

func setup(t *testing.T) (string, *FilesystemCryptoEngine) {
	// Create a temporary directory for testing
	tempDir := t.TempDir()

	// Create a new instance of GoCryptoEngine
	log := helpers.SetupLogger(cconfig.Info, "CA TestCase", "Golang Engine")
	ceconfig := cconfig.CryptoEngineConfigAdapter[FilesystemEngineConfig]{
		ID:       "test-engine",
		Metadata: map[string]any{},
		Type:     cconfig.FilesystemProvider,
		Config:   FilesystemEngineConfig{StorageDirectory: tempDir},
	}

	engine, _ := NewFilesystemPEMEngine(log, ceconfig)

	return tempDir, engine.(*FilesystemCryptoEngine)
}

func teardown(tempDir string) {
	// Remove the temporary directory
	os.RemoveAll(tempDir)
}

func TestVaultCryptoEngine(t *testing.T) {
	table := []struct {
		name     string
		function func(t *testing.T, engine cryptoengines.CryptoEngine)
	}{
		{"CreateECDSAPrivateKey", cryptoengines.SharedTestCreateECDSAPrivateKey},
		{"CreateRSAPrivateKey", cryptoengines.SharedTestCreateRSAPrivateKey},
		{"CreateMLDSA44PrivateKey", cryptoengines.SharedTestCreateMLDSAPrivateKey},
		{"CreateSLHDSASHA2_128sPrivateKey", cryptoengines.SharedTestCreateSLHDSAPrivateKey},
		{"CreateEd25519PrivateKey", cryptoengines.SharedTestCreateEd25519PrivateKey},
		{"CreateMLKEMDecapsulationKey", cryptoengines.SharedTestCreateMLKEMDecapsulationKey},
		{"ImportMLKEMDecapsulationKey", cryptoengines.SharedTestImportMLKEMDecapsulationKey},
		{"MLKEMDecapsulate", cryptoengines.SharedTestMLKEMDecapsulate},
		{"DeleteMLKEMDecapsulationKey", cryptoengines.SharedTestDeleteMLKEMDecapsulationKey},
		{"GetDecapsulationKeyByIDNotFound", cryptoengines.SharedGetDecapsulationKeyNotFound},
		{"ListDecapsulationKeyIDs", cryptoengines.SharedListDecapsulationKeys},
		{"ImportRSAPrivateKey", cryptoengines.SharedTestImportRSAPrivateKey},
		{"ImportECDSAPrivateKey", cryptoengines.SharedTestImportECDSAPrivateKey},
		{"ImportMLDSAPrivateKey", cryptoengines.SharedTestImportMLDSAPrivateKey},
		{"ImportSLHDSAPrivateKey", cryptoengines.SharedTestImportSLHDSAPrivateKey},
		{"CreateCompositeMLDSARSAVariant1PrivateKey", cryptoengines.SharedTestCreateCompositeMLDSARSAPrivateKey},
		{"ImportCompositeMLDSARSAPrivateKey", cryptoengines.SharedTestImportCompositeMLDSARSAPrivateKey},
		{"ImportEd25519PrivateKey", cryptoengines.SharedTestImportEd25519PrivateKey},
		{"SignRSA_PSS", cryptoengines.SharedTestRSAPSSSignature},
		{"SignRSA_PKCS1v1_5", cryptoengines.SharedTestRSAPKCS1v15Signature},
		{"SignECDSA", cryptoengines.SharedTestECDSASignature},
		{"SignMLDSA", cryptoengines.SharedTestMLDSASignature},
		{"SignSLHDSA", cryptoengines.SharedTestSLHDSASignature},
		{"SignCompositeMLDSARSA", cryptoengines.SharedTestCompositeMLDSARSASignature},
		{"DeleteKey", cryptoengines.SharedTestDeleteKey},
		{"GetPrivateKeyByID", cryptoengines.SharedGetKey},
		{"GetPrivateKeyByIDNotFound", cryptoengines.SharedGetKeyNotFound},
		{"ListPrivateKeyIDs", cryptoengines.SharedListKeys},
		{"RenameKey", cryptoengines.SharedRenameKey},
	}

	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir, engine := setup(t)
			defer teardown(tmpDir)

			tt.function(t, engine)
		})
	}

}
