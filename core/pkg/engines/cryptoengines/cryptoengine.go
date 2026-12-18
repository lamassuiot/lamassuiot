package cryptoengines

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
)

type CryptoEngine interface {
	GetEngineConfig() models.CryptoEngineInfo

	ListPrivateKeyIDs(ctx context.Context) ([]string, error)
	GetPrivateKeyByID(ctx context.Context, keyID string) (crypto.Signer, error)
	ListDecapsulationKeyIDs(ctx context.Context) ([]string, error)
	GetDecapsulationKeyByID(ctx context.Context, keyID string) (crypto.Decapsulator, error)

	CreateRSAPrivateKey(ctx context.Context, keySize int) (string, crypto.Signer, error)
	CreateECDSAPrivateKey(ctx context.Context, curve elliptic.Curve) (string, crypto.Signer, error)
	CreateMLDSAPrivateKey(ctx context.Context, dimensions int) (string, crypto.Signer, error)
	CreateSLHDSAPrivateKey(ctx context.Context, paramSet int) (string, crypto.Signer, error)
	CreateCompositeMLDSARSAPrivateKey(ctx context.Context, variant int) (string, crypto.Signer, error)
	CreateEd25519PrivateKey() (string, crypto.Signer, error)
	CreateMLKEMDecapsulationKey(ctx context.Context, parameterSet int) (string, crypto.Decapsulator, error)

	ImportRSAPrivateKey(ctx context.Context, key *rsa.PrivateKey) (string, crypto.Signer, error)
	ImportECDSAPrivateKey(ctx context.Context, key *ecdsa.PrivateKey) (string, crypto.Signer, error)
	ImportMLDSAPrivateKey(key *mldsa.PrivateKey) (string, crypto.Signer, error)
	ImportSLHDSAPrivateKey(key crypto.Signer) (string, crypto.Signer, error)
	ImportCompositeMLDSARSAPrivateKey(key crypto.Signer) (string, crypto.Signer, error)
	ImportEd25519PrivateKey(key ed25519.PrivateKey) (string, crypto.Signer, error)
	ImportMLKEMDecapsulationKey(key crypto.Decapsulator) (string, crypto.Decapsulator, error)

	DeleteKey(ctx context.Context, keyID string) error

	RenameKey(ctx context.Context, oldID, newID string) error
}

var cryptoEngineBuilders = make(map[config.CryptoEngineProvider]func(*logrus.Entry, config.CryptoEngineConfig) (CryptoEngine, error))

func RegisterCryptoEngine(name config.CryptoEngineProvider, builder func(*logrus.Entry, config.CryptoEngineConfig) (CryptoEngine, error)) {
	cryptoEngineBuilders[name] = builder
}

func GetEngineBuilder(name config.CryptoEngineProvider) func(*logrus.Entry, config.CryptoEngineConfig) (CryptoEngine, error) {
	return cryptoEngineBuilders[name]
}
