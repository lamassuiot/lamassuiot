package services

import (
	"context"
	"crypto"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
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

	// Lifecycle (KMIP 2.1 §4.57, C3). Removing a key is RevokeKey with a non-compromise reason, then DestroyKey: the
	// material is destroyed and the metadata stays.
	ActivateKey(ctx context.Context, input KeyActionInput) (*models.Key, error)
	RevokeKey(ctx context.Context, input RevokeKeyInput) (*models.Key, error)
	DestroyKey(ctx context.Context, input KeyActionInput) (*models.Key, error)
	// RestrictKey narrows the usage mask of a key's private object: usages are removed, never added.
	RestrictKey(ctx context.Context, input RestrictKeyInput) (*models.Key, error)
	// CheckKey answers a KMIP Check (§6.1.7). On denial it returns the denied values and errs.ErrKeyUsageNotAllowed or
	// errs.ErrKeyUsageLimitExceeded.
	CheckKey(ctx context.Context, input CheckKeyInput) (*CheckKeyOutput, error)
	// GetKeyAttributes returns the KMIP attributes of an object (§6.1.20): the private object of a key, or ObjectID.
	GetKeyAttributes(ctx context.Context, input GetKeyAttributesInput) (*KeyAttributes, error)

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
	// Usage is what the signature is for: kmip.UsageSign (the default when zero), kmip.UsageCertificateSign or
	// kmip.UsageCRLSign. The key's usage mask must allow it.
	Usage kmip.UsageMask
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

// KeyActionInput addresses what a lifecycle operation acts on: exactly one of Identifier (REST: any identifier of
// GetKeyInput; the operation acts on the key, both objects of a pair) and ObjectID (KMIP: the Unique Identifier of one
// managed object, the public half of a pair included).
type KeyActionInput struct {
	Identifier string
	ObjectID   string
}

// RevokeKeyInput revokes (§6.1.44): a compromise reason makes the key Compromised, any other Deactivated.
// CompromiseOccurrenceDate is only allowed with a compromise reason.
type RevokeKeyInput struct {
	KeyActionInput
	Reason                   kmip.RevocationReasonCode `validate:"required"`
	Message                  string
	CompromiseOccurrenceDate *time.Time
}

// RestrictKeyInput keeps only the Keep usages of the key's private object: its mask becomes mask & Keep.
type RestrictKeyInput struct {
	KeyActionInput
	Keep kmip.UsageMask `validate:"required"`
}

// CheckKeyInput asks whether the object could be used for UsageMask and UsageLimitsCount units (zero / nil: not asked).
type CheckKeyInput struct {
	KeyActionInput
	UsageMask        kmip.UsageMask
	UsageLimitsCount *int64
}

// CheckKeyOutput names the checked object and, on denial, the denied values.
type CheckKeyOutput struct {
	ID                     string
	DeniedUsageMask        kmip.UsageMask
	DeniedUsageLimitsCount *int64
}

// GetKeyAttributesInput selects attributes by KMIP name; no name selects every attribute.
type GetKeyAttributesInput struct {
	KeyActionInput
	Names []string
}

// KeyAttributes are the attributes of the object ID.
type KeyAttributes struct {
	ID         string           `json:"id"`
	Attributes []kmip.Attribute `json:"attributes"`
}
