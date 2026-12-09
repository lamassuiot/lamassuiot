package models

import (
	"encoding/base64"
	"fmt"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"strings"
	"time"

	"gorm.io/gorm"
)

// CertificateKey identifies the KMS key of a certificate and carries only its public material:
// reading a certificate does not grant access to the key's aliases, tags or metadata.
type CertificateKey struct {
	ID        string `json:"id"`
	Digest    string `json:"digest"`
	EngineID  string `json:"engine_id"`
	PKCS11URI string `json:"pkcs11_uri"`
	Algorithm string `json:"algorithm"`
	Size      int    `json:"size"`
	PublicKey string `json:"public_key"`
}

// Key is one key as REST shows it: a row of kms.kms_keys_view, which joins the private object of a pair with its
// public object, or shows a public object that has no private one (C2, KMIP managed objects).
type Key struct {
	// ID is the KMIP Unique Identifier of the key's private object (of its public object when it has no private one):
	// a UUID the KMS assigns, which never changes. PublicKeyID is the id of the public object (equal to ID when the key
	// has no private object). Digest is the hex SHA-256 of the DER SubjectPublicKeyInfo of the public key.
	ID          string `json:"id" gorm:"column:id;primaryKey"`
	PublicKeyID string `json:"public_key_id,omitempty" gorm:"column:public_key_id"`
	Digest      string `json:"digest,omitempty" gorm:"column:digest"`
	EngineID    string `json:"engine_id" gorm:"column:engine_id;serializer:nullstring"`
	// EngineKeyID is the backend's own reference to the key (the engine's digest name today, the provider's identifier
	// for a native engine). Internal: no API, event or authz filter carries it.
	EngineKeyID            string         `json:"-" gorm:"column:engine_key_id;serializer:nullstring"`
	PKCS11URI              string         `json:"pkcs11_uri" gorm:"-"`
	Name                   string         `json:"name" gorm:"column:name;serializer:nullstring"`
	Aliases                []string       `json:"aliases" gorm:"serializer:json"`
	HasPrivateKey          bool           `json:"has_private_key"`
	ObjectType             string         `json:"object_type"`
	State                  string         `json:"state"`
	CryptographicUsageMask int            `json:"cryptographic_usage_mask"`
	Algorithm              string         `json:"algorithm"`
	Size                   int            `json:"size"`
	PublicKey              string         `json:"public_key,omitempty"`
	CreationTS             time.Time      `json:"creation_ts"`
	Tags                   []string       `json:"tags" gorm:"serializer:json"`
	Metadata               map[string]any `json:"metadata" gorm:"serializer:json"`
}

// AfterFind sets the PKCS#11 URI of a key held by an engine: pkcs11:token-id=<engine>;id=<id>;type=<private|public|secret-key>.
func (k *Key) AfterFind(tx *gorm.DB) (err error) {
	k.SetPKCS11URI()
	return nil
}

// SetPKCS11URI sets PKCS11URI from EngineID, ID and HasPrivateKey; a key without engine has none.
func (k *Key) SetPKCS11URI() {
	if k.EngineID == "" {
		k.PKCS11URI = ""
		return
	}
	keyType := "public"
	switch {
	case k.HasPrivateKey:
		keyType = "private"
	case k.ObjectType == "SymmetricKey":
		keyType = "secret-key" // RFC 7512
	}
	k.PKCS11URI = fmt.Sprintf("pkcs11:token-id=%s;id=%s;type=%s", k.EngineID, k.ID, keyType)
}

type Signature []byte

func (c *Signature) String() string {
	return base64.StdEncoding.EncodeToString(*c)
}

func (c *Signature) UnmarshalText(text []byte) error {
	decoded, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil {
		return err
	}

	*c = Signature(decoded)
	return nil
}

type MessageSignature struct {
	Signature Signature `json:"signature"`
}

// EncryptOutput is the result of an encryption: the IV the backend generated (GCM, CBC without caller IV) and the GCM
// tag travel with the ciphertext; the decryption needs them back. Binary fields are base64 in JSON.
type EncryptOutput struct {
	Ciphertext []byte               `json:"ciphertext"`
	IV         []byte               `json:"iv,omitempty"`
	Tag        []byte               `json:"tag,omitempty"`
	Mode       kmip.BlockCipherMode `json:"mode"`
}

type DecryptOutput struct {
	Plaintext []byte `json:"plaintext"`
}

type MessageValidation struct {
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
}

type KeyStats struct {
	TotalKeys                    int            `json:"total_keys"`
	KeysDistributionPerEngine    map[string]int `json:"keys_distribution_per_engine"`
	KeysDistributionPerAlgorithm map[string]int `json:"keys_distribution_per_algorithm"`
}

func ParsePKCS11URI(uri string) (map[string]string, error) {
	result := make(map[string]string)

	// Strip the scheme ("pkcs11:") if present
	uri = strings.TrimPrefix(uri, "pkcs11:")

	// Split key=value pairs by ";"
	parts := strings.SplitSeq(uri, ";")
	for part := range parts {
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("invalid part: %s", part)
		}
		key := kv[0]
		val := kv[1]
		result[key] = val
	}

	return result, nil
}
