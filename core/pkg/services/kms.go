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
	// GetCryptoPolicy returns the effective system crypto policy (restricted algorithms and AES modes).
	GetCryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error)

	GetCryptoProfiles(ctx context.Context, input GetCryptoProfilesInput) (string, error)
	GetCryptoProfile(ctx context.Context, input GetCryptoProfileInput) (*models.CryptoProfile, error)
	CreateCryptoProfile(ctx context.Context, input CreateCryptoProfileInput) (*models.CryptoProfile, error)
	UpdateCryptoProfile(ctx context.Context, input UpdateCryptoProfileInput) (*models.CryptoProfile, error)
	DeleteCryptoProfile(ctx context.Context, input DeleteCryptoProfileInput) error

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
	// CheckKey answers a KMIP Check (§6.1.7). On denial it returns the denied values and errs.ErrKeyUsageNotAllowed or
	// errs.ErrKeyUsageLimitExceeded.
	CheckKey(ctx context.Context, input CheckKeyInput) (*CheckKeyOutput, error)
	// GetKeyAttributes returns the KMIP attributes of an object (§6.1.20): the private object of a key, or ObjectID.
	GetKeyAttributes(ctx context.Context, input GetKeyAttributesInput) (*KeyAttributes, error)

	SignMessage(ctx context.Context, input SignMessageInput) (*models.MessageSignature, error)
	VerifySignature(ctx context.Context, input VerifySignInput) (*models.MessageValidation, error)
	// EncryptMessage and DecryptMessage use an AES key (C4): GCM by default, ECB and CBC only when the crypto policy
	// allows them. A decryption that does not authenticate fails with errs.ErrCryptographicFailure, whatever the cause.
	EncryptMessage(ctx context.Context, input EncryptInput) (*models.EncryptOutput, error)
	DecryptMessage(ctx context.Context, input DecryptInput) (*models.DecryptOutput, error)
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

type GetCryptoProfilesInput struct {
	resources.ListInput[models.CryptoProfile]
}

type GetCryptoProfileInput struct {
	ID string `validate:"required"`
}

// CreateCryptoProfileInput creates a named allow-list of key families and sizes.
type CreateCryptoProfileInput struct {
	Name              string
	Description       string
	AllowedAlgorithms []models.AlgorithmRule
}

type UpdateCryptoProfileInput struct {
	ID                string `validate:"required"`
	Name              string
	Description       string
	AllowedAlgorithms []models.AlgorithmRule
}

type DeleteCryptoProfileInput struct {
	ID string `validate:"required"`
}

// GetKeysByPublicKeyInput finds the keys of a key pair from its public key, which is what links a
// certificate to its key: a certificate's SKI is whatever its issuer wrote. Without EngineID it
// returns every engine's copy of the key.
type GetKeysByPublicKeyInput struct {
	PublicKey crypto.PublicKey `validate:"required"`
	EngineID  string
}

// CreateKeyInput creates a key: AES gives a symmetric key, RSA, ECDSA and EC (stored as ECDSA) a key pair. The fields
// after Metadata carry what KMIP Create and Create Key Pair may set (C4); REST leaves them empty.
type CreateKeyInput struct {
	Algorithm string `validate:"required"`
	Size      int    `validate:"required"`
	EngineID  string
	// Name of the key; empty for a KMIP object without Name (REST requires one: its controller checks it).
	Name     string
	Tags     []string
	Metadata map[string]any

	// UsageMask of the symmetric key or of the private object (nil: Encrypt|Decrypt for AES, Sign|CertificateSign|CRLSign
	// for a pair); PublicUsageMask of the public object (nil: Verify). A bit the object type cannot use is refused.
	UsageMask       *kmip.UsageMask
	PublicUsageMask *kmip.UsageMask
	// PublicName names the public object of a pair, under the same uniqueness rule as Name.
	PublicName string
	// ActivationDate activates the key when it is not in the future. Without it the key starts Active (REST), unless
	// PreActive is set (KMIP Create without Activation Date, §6.1.8).
	ActivationDate *time.Time
	PreActive      bool
	UsageLimits    *kmip.UsageLimits
	// Parameters is the default Cryptographic Parameters of a symmetric key, checked against the crypto policy.
	Parameters *kmip.CryptographicParameters
	// CryptoProfileID names a crypto profile the key spec must also satisfy, after the system crypto policy.
	CryptoProfileID string
}

// SignMessageInput addresses the key with exactly one of Identifier (REST: see GetKeyInput) and ObjectID (KMIP: the
// Unique Identifier of the private object).
type SignMessageInput struct {
	Identifier  string
	ObjectID    string
	Algorithm   string                 `validate:"required"`
	Message     []byte                 `validate:"required"`
	MessageType models.SignMessageType `validate:"required"`
}

// VerifySignInput addresses the key with exactly one of Identifier (REST) and ObjectID (KMIP: the public object).
type VerifySignInput struct {
	Identifier  string
	ObjectID    string
	Algorithm   string                 `validate:"required"`
	Signature   []byte                 `validate:"required"`
	Message     []byte                 `validate:"required"`
	MessageType models.SignMessageType `validate:"required"`
}

// EncryptInput encrypts Plaintext with an AES key. Parameters (nil: none) override the key's stored Cryptographic
// Parameters field by field. IV is the caller's IV, CBC only; AAD is GCM only.
type EncryptInput struct {
	KeyActionInput
	Parameters *kmip.CryptographicParameters
	IV         []byte
	Plaintext  []byte
	AAD        []byte
}

// DecryptInput decrypts what EncryptMessage returned: Ciphertext, IV and Tag as it gave them.
type DecryptInput struct {
	KeyActionInput
	Parameters *kmip.CryptographicParameters
	Ciphertext []byte
	IV         []byte
	Tag        []byte
	AAD        []byte
}

type ImportKeyInput struct {
	PrivateKey any `validate:"required"`
	EngineID   string
	Name       string
	Tags       []string
	Metadata   map[string]any
	// CryptoProfileID names a crypto profile the key spec must also satisfy, after the system crypto policy.
	CryptoProfileID string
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
	Message                  string                    `validate:"max=255"` // the REST bound, on every path
	CompromiseOccurrenceDate *time.Time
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
