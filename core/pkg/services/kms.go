package services

import (
	"context"
	"crypto"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

type KMSService interface {
	GetCryptoEngineProvider(ctx context.Context) ([]*models.CryptoEngineProvider, error)

	GetKeys(ctx context.Context, input GetKeysInput) (string, error)
	GetKey(ctx context.Context, input GetKeyInput) (*models.Key, error)
	GetKeysByPublicKey(ctx context.Context, input GetKeysByPublicKeyInput) ([]*models.Key, error)
	GetKeyStats(ctx context.Context, input GetKeyStatsInput) (*models.KeyStats, error)

	CreateKey(ctx context.Context, input CreateKeyInput) (*models.Key, error)
	ImportKey(ctx context.Context, input ImportKeyInput) (*models.Key, error)

	UpdateKeyMetadata(ctx context.Context, input UpdateKeyMetadataInput) (*models.Key, error)
	UpdateKeyAliases(ctx context.Context, input UpdateKeyAliasesInput) (*models.Key, error)
	UpdateKeyName(ctx context.Context, input UpdateKeyNameInput) (*models.Key, error)
	UpdateKeyTags(ctx context.Context, input UpdateKeyTagsInput) (*models.Key, error)

	DeleteKeyByID(ctx context.Context, input GetKeyInput) error

	SignMessage(ctx context.Context, input SignMessageInput) (*models.MessageSignature, error)
	VerifySignature(ctx context.Context, input VerifySignInput) (*models.MessageValidation, error)
}

// Identifier is the key's id, a PKCS#11 URI (pkcs11:token-id=<engine>;id=<id>;type=<type>, or with the engine name
// of a key stored before C2 in id=), the digest of its public key or an alias. An id, a URI and a unique alias each
// name a single key; a digest resolves only while a single engine holds the public key (C2).
type GetKeyInput struct {
	Identifier string `validate:"required"`
}

type GetKeysInput struct {
	resources.ListInput[models.Key]
}

// GetKeysByPublicKeyInput finds the keys of a key pair from its public key, which is what links a
// certificate to its key: a certificate's SKI is whatever its issuer wrote. Without EngineID it
// returns every engine's copy of the key.
type GetKeysByPublicKeyInput struct {
	PublicKey crypto.PublicKey `validate:"required"`
	EngineID  string
}

type CreateKeyInput struct {
	Algorithm string `validate:"required"`
	Size      int    `validate:"required"`
	EngineID  string
	Name      string `validate:"required"`
	Tags      []string
	Metadata  map[string]any
}

// Identifier: see GetKeyInput.
type SignMessageInput struct {
	Identifier  string                 `validate:"required"`
	Algorithm   string                 `validate:"required"`
	Message     []byte                 `validate:"required"`
	MessageType models.SignMessageType `validate:"required"`
}

type VerifySignInput struct {
	Identifier  string                 `validate:"required"`
	Algorithm   string                 `validate:"required"`
	Signature   []byte                 `validate:"required"`
	Message     []byte                 `validate:"required"`
	MessageType models.SignMessageType `validate:"required"`
}

type ImportKeyInput struct {
	PrivateKey any `validate:"required"`
	EngineID   string
	Name       string
	Tags       []string
	Metadata   map[string]any
}

type UpdateKeyMetadataInput struct {
	ID      string                  `validate:"required"`
	Patches []models.PatchOperation `validate:"required"`
}

type UpdateKeyAliasesInput struct {
	ID      string                  `validate:"required"`
	Patches []models.PatchOperation `validate:"required"`
}

type UpdateKeyNameInput struct {
	ID   string `validate:"required"`
	Name string `validate:"required"`
}

type UpdateKeyTagsInput struct {
	ID   string   `validate:"required"`
	Tags []string `validate:"required"`
}

type GetKeyStatsInput struct {
	QueryParameters *resources.QueryParameters
}
