package filesystem

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/software"
	"github.com/sirupsen/logrus"
)

const kemSubdirectory = "kem"

type FilesystemCryptoEngine struct {
	softCryptoEngine *software.SoftwareCryptoEngine
	config           models.CryptoEngineInfo
	storageDirectory string
	logger           *logrus.Entry
}

func NewFilesystemPEMEngine(logger *logrus.Entry, conf config.CryptoEngineConfigAdapter[FilesystemEngineConfig]) (cryptoengines.CryptoEngine, error) {
	lGo := logger.WithField("subsystem-provider", "GoSoft")

	defaultMeta := map[string]any{
		"lamassu.io/cryptoengine.golang.storage-path": conf,
	}

	err := checkAndCreateStorageDir(lGo, conf.Config.StorageDirectory)
	if err != nil {
		return nil, err
	}

	err = checkAndCreateStorageDir(lGo, filepath.Join(conf.Config.StorageDirectory, kemSubdirectory))
	if err != nil {
		return nil, err
	}

	meta := helpers.MergeMaps(&defaultMeta, &conf.Metadata)
	engine := software.NewSoftwareCryptoEngine(lGo)

	return &FilesystemCryptoEngine{
		logger:           lGo,
		softCryptoEngine: engine,
		storageDirectory: conf.Config.StorageDirectory,
		config: models.CryptoEngineInfo{
			Type:              models.Golang,
			SecurityLevel:     models.SL0,
			Provider:          "Golang",
			Name:              runtime.Version(),
			Metadata:          *meta,
			SupportedKeyTypes: engine.GetEngineConfig().SupportedKeyTypes,
		},
	}, nil
}

func (engine *FilesystemCryptoEngine) kemDirectory() string {
	return filepath.Join(engine.storageDirectory, kemSubdirectory)
}

func (engine *FilesystemCryptoEngine) GetEngineConfig() models.CryptoEngineInfo {
	return engine.config
}

func (engine *FilesystemCryptoEngine) GetPrivateKeyByID(ctx context.Context, keyID string) (crypto.Signer, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	lFunc.Debugf("reading %s Key", keyID)
	file := filepath.Join(engine.storageDirectory, keyID)

	pemBytes, err := os.ReadFile(file)
	if err != nil {
		lFunc.Errorf("Could not read %s Key: %s", keyID, err)
		return nil, err
	}

	return engine.softCryptoEngine.ParsePrivateKey(pemBytes)
}

func (engine *FilesystemCryptoEngine) ListPrivateKeyIDs(ctx context.Context) ([]string, error) {
	entries, err := os.ReadDir(engine.storageDirectory)
	if err != nil {
		return nil, err
	}

	var keyIDs []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		keyIDs = append(keyIDs, entry.Name())
	}

	return keyIDs, nil
}

func (engine *FilesystemCryptoEngine) ListDecapsulationKeyIDs(ctx context.Context) ([]string, error) {
	entries, err := os.ReadDir(engine.kemDirectory())
	if err != nil {
		return nil, err
	}

	var keyIDs []string
	for _, entry := range entries {
		if !entry.IsDir() {
			keyIDs = append(keyIDs, entry.Name())
		}
	}

	return keyIDs, nil
}

func (engine *FilesystemCryptoEngine) GetDecapsulationKeyByID(ctx context.Context, keyID string) (crypto.Decapsulator, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	lFunc.Debugf("reading %s decapsulation key", keyID)

	pemBytes, err := os.ReadFile(filepath.Join(engine.kemDirectory(), keyID))
	if err != nil {
		lFunc.Errorf("could not read %s decapsulation key: %s", keyID, err)
		return nil, err
	}

	return engine.softCryptoEngine.ParseDecapsulationKey(pemBytes)
}

func (engine *FilesystemCryptoEngine) RenameKey(ctx context.Context, oldID, newID string) error {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	lFunc.Debugf("renaming key %s to %s", oldID, newID)
	err := os.Rename(filepath.Join(engine.storageDirectory, oldID), filepath.Join(engine.storageDirectory, newID))
	if err != nil {
		lFunc.Errorf("could not rename key %s to %s: %s", oldID, newID, err)
		return err
	}

	lFunc.Debugf("key %s successfully renamed to %s", oldID, newID)
	return nil
}

func (engine *FilesystemCryptoEngine) CreateRSAPrivateKey(ctx context.Context, keySize int) (string, crypto.Signer, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	lFunc.Debugf("creating RSA private key")

	_, key, err := engine.softCryptoEngine.CreateRSAPrivateKey(ctx, keySize)
	if err != nil {
		lFunc.Errorf("could not create RSA private key: %s", err)
		return "", nil, err
	}

	lFunc.Debugf("RSA key successfully generated")
	return engine.importKey(ctx, key)
}

func (engine *FilesystemCryptoEngine) CreateECDSAPrivateKey(ctx context.Context, curve elliptic.Curve) (string, crypto.Signer, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	lFunc.Debugf("creating ECDSA private key")

	_, key, err := engine.softCryptoEngine.CreateECDSAPrivateKey(ctx, curve)
	if err != nil {
		lFunc.Errorf("could not create ECDSA private key: %s", err)
		return "", nil, err
	}

	lFunc.Debugf("ECDSA key successfully generated")
	return engine.importKey(ctx, key)
}

func (engine *FilesystemCryptoEngine) CreateMLDSAPrivateKey(ctx context.Context, dimensions int) (string, crypto.Signer, error) {
	engine.logger.Debugf("creating ML-DSA-%v private key", dimensions)

	_, key, err := engine.softCryptoEngine.CreateMLDSAPrivateKey(ctx, dimensions)
	if err != nil {
		engine.logger.Errorf("could not create ML-DSA-%v private key: %s", dimensions, err)
		return "", nil, err
	}

	engine.logger.Debugf("ML-DSA-%v key successfully generated", dimensions)
	return engine.importKey(ctx, key)
}

func (engine *FilesystemCryptoEngine) CreateEd25519PrivateKey() (string, crypto.Signer, error) {
	engine.logger.Debugf("creating Ed25519 private key")

	_, key, err := engine.softCryptoEngine.CreateEd25519PrivateKey()
	if err != nil {
		engine.logger.Errorf("could not Ed25519 private key: %s", err)
		return "", nil, err
	}

	engine.logger.Debugf("Ed25519 key successfully generated")
	return engine.importKey(context.Background(), key)
}

func (engine *FilesystemCryptoEngine) DeleteKey(ctx context.Context, keyID string) error {
	err := os.Remove(filepath.Join(engine.storageDirectory, keyID))
	if errors.Is(err, os.ErrNotExist) {
		return os.Remove(filepath.Join(engine.kemDirectory(), keyID))
	}

	return err
}

func (engine *FilesystemCryptoEngine) CreateMLKEMDecapsulationKey(ctx context.Context, parameterSet int) (string, crypto.Decapsulator, error) {
	engine.logger.Debugf("creating ML-KEM-%v decapsulation key", parameterSet)

	_, key, err := engine.softCryptoEngine.CreateMLKEMDecapsulationKey(ctx, parameterSet)
	if err != nil {
		engine.logger.Errorf("could not create ML-KEM-%v decapsulation key: %s", parameterSet, err)
		return "", nil, err
	}

	return engine.importDecapsulationKey(ctx, key)
}

func (engine *FilesystemCryptoEngine) ImportMLKEMDecapsulationKey(key crypto.Decapsulator) (string, crypto.Decapsulator, error) {
	engine.logger.Debugf("importing ML-KEM decapsulation key")

	_, key, err := engine.softCryptoEngine.ImportMLKEMDecapsulationKey(key)
	if err != nil {
		engine.logger.Errorf("could not import ML-KEM decapsulation key: %s", err)
		return "", nil, err
	}

	return engine.importDecapsulationKey(context.Background(), key)
}

func (engine *FilesystemCryptoEngine) ImportRSAPrivateKey(ctx context.Context, key *rsa.PrivateKey) (string, crypto.Signer, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	lFunc.Debugf("importing RSA private key")

	keyID, signer, err := engine.importKey(ctx, key)
	if err != nil {
		lFunc.Errorf("could not import RSA key: %s", err)
		return "", nil, err
	}

	lFunc.Debugf("RSA key successfully imported")
	return keyID, signer, nil
}

func (engine *FilesystemCryptoEngine) ImportECDSAPrivateKey(ctx context.Context, key *ecdsa.PrivateKey) (string, crypto.Signer, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	lFunc.Debugf("importing ECDSA private key")

	keyID, signer, err := engine.importKey(ctx, key)
	if err != nil {
		lFunc.Errorf("could not import ECDSA key: %s", err)
		return "", nil, err
	}

	lFunc.Debugf("ECDSA key successfully imported")
	return keyID, signer, nil
}

func (engine *FilesystemCryptoEngine) ImportMLDSAPrivateKey(key *mldsa.PrivateKey) (string, crypto.Signer, error) {
	engine.logger.Debugf("importing MLDSA private key")

	keyID, signer, err := engine.importKey(context.Background(), key)
	if err != nil {
		engine.logger.Errorf("could not import MLDSA key: %s", err)
		return "", nil, err
	}

	engine.logger.Debugf("MLDSA key successfully imported")
	return keyID, signer, nil
}

func (engine *FilesystemCryptoEngine) CreateSLHDSAPrivateKey(ctx context.Context, paramSet int) (string, crypto.Signer, error) {
	engine.logger.Debugf("creating SLH-DSA paramSet=%v private key", paramSet)

	_, key, err := engine.softCryptoEngine.CreateSLHDSAPrivateKey(ctx, paramSet)
	if err != nil {
		engine.logger.Errorf("could not create SLH-DSA paramSet=%v private key: %s", paramSet, err)
		return "", nil, err
	}

	engine.logger.Debugf("SLH-DSA paramSet=%v key successfully generated", paramSet)
	return engine.importKey(ctx, key)
}

func (engine *FilesystemCryptoEngine) ImportSLHDSAPrivateKey(key crypto.Signer) (string, crypto.Signer, error) {
	engine.logger.Debugf("importing SLH-DSA private key")

	keyID, signer, err := engine.importKey(context.Background(), key)
	if err != nil {
		engine.logger.Errorf("could not import SLH-DSA key: %s", err)
		return "", nil, err
	}

	engine.logger.Debugf("SLH-DSA key successfully imported")
	return keyID, signer, nil
}

func (engine *FilesystemCryptoEngine) CreateCompositeMLDSARSAPrivateKey(ctx context.Context, variant int) (string, crypto.Signer, error) {
	engine.logger.Debugf("creating Composite-ML-DSA-RSA variant=%v private key", variant)

	_, key, err := engine.softCryptoEngine.CreateCompositeMLDSARSAPrivateKey(ctx, variant)
	if err != nil {
		engine.logger.Errorf("could not create Composite-ML-DSA-RSA variant=%v private key: %s", variant, err)
		return "", nil, err
	}

	engine.logger.Debugf("Composite-ML-DSA-RSA variant=%v key successfully generated", variant)
	return engine.importKey(ctx, key)
}

func (engine *FilesystemCryptoEngine) ImportCompositeMLDSARSAPrivateKey(key crypto.Signer) (string, crypto.Signer, error) {
	engine.logger.Debugf("importing Composite-ML-DSA-RSA private key")

	keyID, signer, err := engine.importKey(context.Background(), key)
	if err != nil {
		engine.logger.Errorf("could not import Composite-ML-DSA-RSA key: %s", err)
		return "", nil, err
	}

	engine.logger.Debugf("Composite-ML-DSA-RSA key successfully imported")
	return keyID, signer, nil
}

func (engine *FilesystemCryptoEngine) ImportEd25519PrivateKey(key ed25519.PrivateKey) (string, crypto.Signer, error) {
	engine.logger.Debugf("importing E25519 private key")

	keyID, signer, err := engine.importKey(context.Background(), key)
	if err != nil {
		engine.logger.Errorf("could not import E25519 key: %s", err)
		return "", nil, err
	}

	engine.logger.Debugf("E25519 key successfully imported")
	return keyID, signer, nil
}

func (engine *FilesystemCryptoEngine) importKey(ctx context.Context, key any) (string, crypto.Signer, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)
	pubKey := key.(crypto.Signer).Public()

	keyID, err := engine.softCryptoEngine.EncodePKIXPublicKeyDigest(ctx, pubKey)
	if err != nil {
		lFunc.Errorf("could not encode public key digest: %s", err)
		return "", nil, err
	}

	b64PemKey, err := engine.softCryptoEngine.MarshalAndEncodePKIXPrivateKey(ctx, key)
	if err != nil {
		lFunc.Errorf("could not marshal and encode private key: %s", err)
		return "", nil, err
	}

	pemKey, err := base64.StdEncoding.DecodeString(b64PemKey)
	if err != nil {
		lFunc.Errorf("could not decode RSA private key: %s", err)
		return "", nil, err
	}

	file := filepath.Join(engine.storageDirectory, keyID)
	err = os.WriteFile(file, pemKey, 0600)
	if err != nil {
		lFunc.Errorf("could not store RSA private key: %s", err)
		return "", nil, err
	}

	signer, err := engine.GetPrivateKeyByID(ctx, keyID)
	if err != nil {
		lFunc.Errorf("could not get private key by ID: %s", err)
		return "", nil, err
	}

	return keyID, signer, nil
}

func (engine *FilesystemCryptoEngine) importDecapsulationKey(ctx context.Context, key crypto.Decapsulator) (string, crypto.Decapsulator, error) {
	lFunc := helpers.ConfigureLogger(ctx, engine.logger)

	keyID, err := engine.softCryptoEngine.EncodePKIXPublicKeyDigest(ctx, key.Encapsulator())
	if err != nil {
		lFunc.Errorf("could not encode public key digest: %s", err)
		return "", nil, err
	}

	b64PemKey, err := engine.softCryptoEngine.MarshalAndEncodePKIXPrivateKey(ctx, key)
	if err != nil {
		lFunc.Errorf("could not marshal and encode decapsulation key: %s", err)
		return "", nil, err
	}

	pemKey, err := base64.StdEncoding.DecodeString(b64PemKey)
	if err != nil {
		lFunc.Errorf("could not decode decapsulation key: %s", err)
		return "", nil, err
	}

	err = os.WriteFile(filepath.Join(engine.kemDirectory(), keyID), pemKey, 0600)
	if err != nil {
		lFunc.Errorf("could not store decapsulation key: %s", err)
		return "", nil, err
	}

	decapsulator, err := engine.GetDecapsulationKeyByID(ctx, keyID)
	if err != nil {
		lFunc.Errorf("could not get decapsulation key by ID: %s", err)
		return "", nil, err
	}

	return keyID, decapsulator, nil
}

func checkAndCreateStorageDir(logger *logrus.Entry, dir string) error {
	var err error
	if _, err = os.Stat(dir); os.IsNotExist(err) {
		logger.Warnf("storage directory %s does not exist. Will create such directory", dir)
		err = os.MkdirAll(dir, 0750)
		if err != nil {
			logger.Errorf("something went wrong while creating storage path: %s", err)
		}
		return err
	} else if err != nil {
		logger.Errorf("something went wrong while checking storage: %s", err)
		return err
	}

	return nil
}
