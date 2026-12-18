package cryptoengines

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

type mockCryptoEngine struct{}

func (m *mockCryptoEngine) GetEngineConfig() models.CryptoEngineInfo {
	return models.CryptoEngineInfo{}
}

func (m *mockCryptoEngine) GetPrivateKeyByID(ctx context.Context, keyID string) (crypto.Signer, error) {
	return nil, nil
}

func (m *mockCryptoEngine) ListPrivateKeyIDs(ctx context.Context) ([]string, error) {
	return nil, nil
}

func (m *mockCryptoEngine) ListDecapsulationKeyIDs(ctx context.Context) ([]string, error) {
	return nil, nil
}

func (m *mockCryptoEngine) GetDecapsulationKeyByID(ctx context.Context, keyID string) (crypto.Decapsulator, error) {
	return nil, nil
}

func (m *mockCryptoEngine) CreateMLKEMDecapsulationKey(ctx context.Context, parameterSet int) (string, crypto.Decapsulator, error) {
	return "", nil, nil
}

func (m *mockCryptoEngine) ImportMLKEMDecapsulationKey(key crypto.Decapsulator) (string, crypto.Decapsulator, error) {
	return "", key, nil
}

func (m *mockCryptoEngine) CreateRSAPrivateKey(ctx context.Context, keySize int) (string, crypto.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, keySize)
	return "", key, err
}

func (m *mockCryptoEngine) CreateECDSAPrivateKey(ctx context.Context, curve elliptic.Curve) (string, crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	return "", key, err
}

func (m *mockCryptoEngine) CreateMLDSAPrivateKey(ctx context.Context, dimensions int) (string, crypto.Signer, error) {
	return "", nil, errors.New("mock: ML-DSA not implemented")
}

func (m *mockCryptoEngine) CreateSLHDSAPrivateKey(ctx context.Context, paramSet int) (string, crypto.Signer, error) {
	return "", nil, errors.New("mock: SLH-DSA not implemented")
}

func (m *mockCryptoEngine) CreateCompositeMLDSARSAPrivateKey(ctx context.Context, variant int) (string, crypto.Signer, error) {
	return "", nil, errors.New("mock: Composite-ML-DSA-RSA not implemented")
}

func (m *mockCryptoEngine) CreateEd25519PrivateKey() (string, crypto.Signer, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return "", key, err
}

func (m *mockCryptoEngine) ImportRSAPrivateKey(ctx context.Context, key *rsa.PrivateKey) (string, crypto.Signer, error) {
	return "", key, nil
}

func (m *mockCryptoEngine) ImportECDSAPrivateKey(ctx context.Context, key *ecdsa.PrivateKey) (string, crypto.Signer, error) {
	return "", key, nil
}

func (m *mockCryptoEngine) ImportMLDSAPrivateKey(key *mldsa.PrivateKey) (string, crypto.Signer, error) {
	return "", key, nil
}

func (m *mockCryptoEngine) ImportSLHDSAPrivateKey(key crypto.Signer) (string, crypto.Signer, error) {
	return "", key, nil
}

func (m *mockCryptoEngine) ImportCompositeMLDSARSAPrivateKey(key crypto.Signer) (string, crypto.Signer, error) {
	return "", key, nil
}

func (m *mockCryptoEngine) ImportEd25519PrivateKey(key ed25519.PrivateKey) (string, crypto.Signer, error) {
	return "", key, nil
}

func (m *mockCryptoEngine) DeleteKey(ctx context.Context, keyID string) error {
	return nil
}

func (m *mockCryptoEngine) RenameKey(ctx context.Context, keyID string, newKeyID string) error {
	return nil
}

func TestRegisterCryptoEngine(t *testing.T) {
	builder := func(logger *logrus.Entry, config config.CryptoEngineConfig) (CryptoEngine, error) {
		return &mockCryptoEngine{}, nil
	}
	RegisterCryptoEngine(config.CryptoEngineProvider("mock"), builder)
	assert.NotNil(t, cryptoEngineBuilders[config.CryptoEngineProvider("mock")])
}

func TestGetEngineBuilder(t *testing.T) {
	builder := func(logger *logrus.Entry, config config.CryptoEngineConfig) (CryptoEngine, error) {
		return &mockCryptoEngine{}, nil
	}
	RegisterCryptoEngine(config.CryptoEngineProvider("mock"), builder)
	retrievedBuilder := GetEngineBuilder(config.CryptoEngineProvider("mock"))
	assert.NotNil(t, retrievedBuilder)
}
