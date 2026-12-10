package mock

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/mock"
)

type MockKMSService struct {
	mock.Mock
}

// GetCryptoEngineProvider returns available crypto engine providers
func (m *MockKMSService) GetCryptoEngineProvider(ctx context.Context) ([]*models.CryptoEngineProvider, error) {
	args := m.Called(ctx)
	return args.Get(0).([]*models.CryptoEngineProvider), args.Error(1)
}

// GetCryptoPolicy returns the effective system crypto policy
func (m *MockKMSService) GetCryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error) {
	args := m.Called(ctx)
	p, _ := args.Get(0).(*models.CryptoPolicy)
	return p, args.Error(1)
}

// GetKeyStats returns key statistics with optional filtering
func (m *MockKMSService) GetKeyStats(ctx context.Context, input services.GetKeyStatsInput) (*models.KeyStats, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.KeyStats), args.Error(1)
}

// GetKeys returns a paginated list of keys
func (m *MockKMSService) GetKeys(ctx context.Context, input services.GetKeysInput) (string, error) {
	args := m.Called(ctx, input)
	return args.String(0), args.Error(1)
}

// GetKey returns a specific key by identifier (KeyID, Alias, or PKCS11URI)
func (m *MockKMSService) GetKey(ctx context.Context, input services.GetKeyInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.Key), args.Error(1)
}

// GetKeysByPublicKey returns the keys of a key pair from its public key
func (m *MockKMSService) GetKeysByPublicKey(ctx context.Context, input services.GetKeysByPublicKeyInput) ([]*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).([]*models.Key), args.Error(1)
}

// CreateKey creates a new cryptographic key
func (m *MockKMSService) CreateKey(ctx context.Context, input services.CreateKeyInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.Key), args.Error(1)
}

// ImportKey imports an existing private key
func (m *MockKMSService) ImportKey(ctx context.Context, input services.ImportKeyInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.Key), args.Error(1)
}

// UpdateKeyMetadata updates the metadata of a key
func (m *MockKMSService) UpdateKeyMetadata(ctx context.Context, input services.UpdateKeyMetadataInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.Key), args.Error(1)
}

// UpdateKeyAliases updates the aliases of a key
func (m *MockKMSService) UpdateKeyAliases(ctx context.Context, input services.UpdateKeyAliasesInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.Key), args.Error(1)
}

// UpdateKeyName updates the name of a key
func (m *MockKMSService) UpdateKeyName(ctx context.Context, input services.UpdateKeyNameInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.Key), args.Error(1)
}

// UpdateKeyTags updates the tags of a key
func (m *MockKMSService) UpdateKeyTags(ctx context.Context, input services.UpdateKeyTagsInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.Key), args.Error(1)
}

// SignMessage signs a message using a key
func (m *MockKMSService) SignMessage(ctx context.Context, input services.SignMessageInput) (*models.MessageSignature, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.MessageSignature), args.Error(1)
}

// VerifySignature verifies a signature against a message
func (m *MockKMSService) VerifySignature(ctx context.Context, input services.VerifySignInput) (*models.MessageValidation, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*models.MessageValidation), args.Error(1)
}

func (m *MockKMSService) EncryptMessage(ctx context.Context, input services.EncryptInput) (*models.EncryptOutput, error) {
	args := m.Called(ctx, input)
	out, _ := args.Get(0).(*models.EncryptOutput)
	return out, args.Error(1)
}

func (m *MockKMSService) DecryptMessage(ctx context.Context, input services.DecryptInput) (*models.DecryptOutput, error) {
	args := m.Called(ctx, input)
	out, _ := args.Get(0).(*models.DecryptOutput)
	return out, args.Error(1)
}

func (m *MockKMSService) ActivateKey(ctx context.Context, input services.KeyActionInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	key, _ := args.Get(0).(*models.Key)
	return key, args.Error(1)
}

func (m *MockKMSService) RevokeKey(ctx context.Context, input services.RevokeKeyInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	key, _ := args.Get(0).(*models.Key)
	return key, args.Error(1)
}

func (m *MockKMSService) DestroyKey(ctx context.Context, input services.KeyActionInput) (*models.Key, error) {
	args := m.Called(ctx, input)
	key, _ := args.Get(0).(*models.Key)
	return key, args.Error(1)
}

func (m *MockKMSService) CheckKey(ctx context.Context, input services.CheckKeyInput) (*services.CheckKeyOutput, error) {
	args := m.Called(ctx, input)
	out, _ := args.Get(0).(*services.CheckKeyOutput)
	return out, args.Error(1)
}

func (m *MockKMSService) GetKeyAttributes(ctx context.Context, input services.GetKeyAttributesInput) (*services.KeyAttributes, error) {
	args := m.Called(ctx, input)
	out, _ := args.Get(0).(*services.KeyAttributes)
	return out, args.Error(1)
}

func (m *MockKMSService) GetCryptoProfiles(ctx context.Context, input services.GetCryptoProfilesInput) (string, error) {
	args := m.Called(ctx, input)
	return args.String(0), args.Error(1)
}

func (m *MockKMSService) GetCryptoProfile(ctx context.Context, input services.GetCryptoProfileInput) (*models.CryptoProfile, error) {
	args := m.Called(ctx, input)
	p, _ := args.Get(0).(*models.CryptoProfile)
	return p, args.Error(1)
}

func (m *MockKMSService) CreateCryptoProfile(ctx context.Context, input services.CreateCryptoProfileInput) (*models.CryptoProfile, error) {
	args := m.Called(ctx, input)
	p, _ := args.Get(0).(*models.CryptoProfile)
	return p, args.Error(1)
}

func (m *MockKMSService) UpdateCryptoProfile(ctx context.Context, input services.UpdateCryptoProfileInput) (*models.CryptoProfile, error) {
	args := m.Called(ctx, input)
	p, _ := args.Get(0).(*models.CryptoProfile)
	return p, args.Error(1)
}

func (m *MockKMSService) DeleteCryptoProfile(ctx context.Context, input services.DeleteCryptoProfileInput) error {
	args := m.Called(ctx, input)
	return args.Error(0)
}
