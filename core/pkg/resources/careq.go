package resources

import (
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

type CreateCABody struct {
	ParentID            string                  `json:"parent_id"`
	Subject             models.Subject          `json:"subject"`
	KeyMetadata         models.KeyMetadata      `json:"key_metadata"`
	CAExpiration        models.Validity         `json:"ca_expiration"`
	ProfileID           string                  `json:"profile_id"`
	EngineID            string                  `json:"engine_id"`
	Metadata            map[string]any          `json:"metadata"`
	CAIssuanceProfileID string                  `json:"ca_issuance_profile_id,omitempty"`
	CAIssuanceProfile   *models.IssuanceProfile `json:"ca_issuance_profile,omitempty"`
}

type RequestCABody struct {
	ID          string             `json:"id"`
	Subject     models.Subject     `json:"subject"`
	KeyMetadata models.KeyMetadata `json:"key_metadata"`
	EngineID    string             `json:"engine_id"`
	Metadata    map[string]any     `json:"metadata"`
}

type ImportCABody struct {
	EngineID      string                    `json:"engine_id"`
	ParentID      string                    `json:"parent_id"`
	CARequestID   string                    `json:"ca_request_id"`
	CAPrivateKey  string                    `json:"private_key"` //b64 from PEM
	CACertificate *models.X509Certificate   `json:"ca"`
	CAChain       []*models.X509Certificate `json:"ca_chain"`
	CAType        models.CertificateType    `json:"ca_type"`
	ProfileID     string                    `json:"profile_id"`
}

type UpdateCAMetadataBody struct {
	Patches []models.PatchOperation `json:"patches"`
}

type SignCertificateBody struct {
	CertRequest *models.X509CertificateRequest `json:"csr"`
	Profile     *models.IssuanceProfile        `json:"profile"`
	ProfileID   string                         `json:"profile_id"`
}

type ReissueCACertificateBody struct {
	Profile   *models.IssuanceProfile `json:"profile"`
	ProfileID string                  `json:"profile_id"`
}

type CreateCertificateBodyKeySpec struct {
	Type          models.KeyType `json:"type"`
	Bits          int            `json:"bits"`
	EngineID      string         `json:"engine_id"`
	KeyIdentifier string         `json:"key_identifier"`
}

type CreateCertificateBody struct {
	CAID              string                       `json:"ca_id"               validate:"required"`
	KeySpec           CreateCertificateBodyKeySpec `json:"key_spec"            validate:"required"`
	Subject           models.Subject               `json:"subject"             validate:"required"`
	IssuanceProfileID string                       `json:"issuance_profile_id"`
	IssuanceProfile   *models.IssuanceProfile      `json:"issuance_profile"`
	Metadata          map[string]any               `json:"metadata"`
}

type UpdateCertificateStatusBody struct {
	NewStatus        models.CertificateStatus `json:"status"`
	RevocationReason models.RevocationReason  `json:"revocation_reason"`
}

type UpdateCAProfileBody struct {
	ProfileID string `json:"profile_id" validate:"required"`
}

type UpdateCertificateMetadataBody struct {
	Patches []models.PatchOperation `json:"patches" validate:"required"`
}

type GetCertificatesByExpirationDateQueryParams struct {
	ExpiresAfter  time.Time `form:"expires_after"`
	ExpiresBefore time.Time `form:"expires_before"`
}

// La estructura necesaria para la llamada

type GetCertificateStatus struct {
	CAID      string                   `json:"CAID"`
	Status    models.CertificateStatus `json:"status"`
	ListInput []models.Certificate     `json:"lostCertificates"`
}

type ImportCertificateBody struct {
	Metadata    map[string]any          `json:"metadata"`
	Certificate *models.X509Certificate `json:"certificate"`
}

// KMS
type CreateKeyBody struct {
	Algorithm string         `json:"algorithm"`
	Size      int            `json:"size"`
	EngineID  string         `json:"engine_id"`
	Name      string         `json:"name"`
	Tags      []string       `json:"tags"`
	Metadata  map[string]any `json:"metadata"`
}

type UpdateKeyMetadataBody struct {
	Patches []models.PatchOperation `json:"patches"`
}

type UpdateKeyAliasesBody struct {
	Patches []models.PatchOperation `json:"patches"`
}

type UpdateKeyNameBody struct {
	Name string `json:"name"`
}

type UpdateKeyTagsBody struct {
	Tags []string `json:"tags"`
}

type SignMessageBody struct {
	Algorithm   string                 `json:"algorithm"`
	Message     []byte                 `json:"message"`
	MessageType models.SignMessageType `json:"message_type"`
}

// EncryptBody encrypts with an AES key (C4). Binary fields are base64. Mode and Padding take KMIP names (GCM, CBC,
// ECB; None, PKCS5); empty uses the key's default, then GCM. IV is the caller's IV, CBC only.
type EncryptBody struct {
	Plaintext []byte `json:"plaintext"`
	AAD       []byte `json:"aad,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Padding   string `json:"padding,omitempty"`
	IV        []byte `json:"iv,omitempty"`
}

// DecryptBody decrypts what the encrypt endpoint returned.
type DecryptBody struct {
	Ciphertext []byte `json:"ciphertext"`
	IV         []byte `json:"iv,omitempty"`
	Tag        []byte `json:"tag,omitempty"`
	AAD        []byte `json:"aad,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Padding    string `json:"padding,omitempty"`
}

// DeactivateKeyBody deactivates a key: Reason is a non-compromise KMIP revocation reason, CessationOfOperation when empty.
type DeactivateKeyBody struct {
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// RevokeKeyBody marks a key compromised: Reason is KeyCompromise or CACompromise.
type RevokeKeyBody struct {
	Reason                   string     `json:"reason"`
	Message                  string     `json:"message,omitempty"`
	CompromiseOccurrenceDate *time.Time `json:"compromise_occurrence_date,omitempty"`
}

type VerifySignBody struct {
	Algorithm   string                 `json:"algorithm"`
	Message     []byte                 `json:"message"`
	Signature   []byte                 `json:"signature"`
	MessageType models.SignMessageType `json:"message_type"`
}

type ImportKeyBody struct {
	PrivateKey string         `json:"private_key"`
	EngineID   string         `json:"engine_id"`
	Name       string         `json:"name"`
	Tags       []string       `json:"tags"`
	Metadata   map[string]any `json:"metadata"`
}

// GetKeysByPublicKeyBody carries a base64-encoded PEM PUBLIC KEY.
type GetKeysByPublicKeyBody struct {
	PublicKey string `json:"public_key"`
	EngineID  string `json:"engine_id"`
}

type CreateUpdateIssuanceProfileBody struct {
	Name                   string                                     `json:"name"`
	Description            string                                     `json:"description"`
	Validity               models.Validity                            `json:"validity"`
	SignAsCA               bool                                       `json:"sign_as_ca"`
	HonorKeyUsage          bool                                       `json:"honor_key_usage"`
	KeyUsage               models.X509KeyUsage                        `json:"key_usage"`
	HonorExtendedKeyUsages bool                                       `json:"honor_extended_key_usages"`
	ExtendedKeyUsages      []models.X509ExtKeyUsage                   `json:"extended_key_usages"`
	HonorSubject           bool                                       `json:"honor_subject"`
	Subject                models.Subject                             `json:"subject"`
	HonorExtensions        bool                                       `json:"honor_extensions"`
	CryptoEnforcement      CreateIssuanceProfileCryptoEnforcementBody `json:"crypto_enforcement"`
}

type CreateIssuanceProfileCryptoEnforcementBody struct {
	Enabled              bool  `json:"enabled"`
	AllowRSAKeys         bool  `json:"allow_rsa_keys"`
	AllowedRSAKeySizes   []int `json:"allowed_rsa_key_sizes"`
	AllowECDSAKeys       bool  `json:"allow_ecdsa_keys"`
	AllowedECDSAKeySizes []int `json:"allowed_ecdsa_key_sizes"`
}
