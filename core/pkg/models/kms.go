package models

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

// CertificateKey identifies the KMS key of a certificate and carries only its public material:
// reading a certificate does not grant access to the key's aliases, tags or metadata.
type CertificateKey struct {
	KeyID     string `json:"key_id"`
	EngineID  string `json:"engine_id"`
	PKCS11URI string `json:"pkcs11_uri"`
	Algorithm string `json:"algorithm"`
	Size      int    `json:"size"`
	PublicKey string `json:"public_key"`
}

// KMS
type Key struct {
	PKCS11URI string `json:"pkcs11_uri" gorm:"-"`
	// ID is a UUID the database assigns when the key is stored; Digest is the hex SHA-256 of the DER
	// SubjectPublicKeyInfo of its public key. Either one finds the key, as does an alias.
	//
	// The primary key of the table is still (key_id, engine_id), and the model says so: otherwise gorm takes the
	// field called ID for it, and saving a key without an id would insert it instead of updating it.
	ID            string         `json:"id" gorm:"column:id;default:gen_random_uuid()"`
	Digest        string         `json:"digest" gorm:"column:digest"`
	KeyID         string         `json:"key_id" gorm:"primaryKey"`
	TenantID      string         `json:"tenant_id" gorm:"index;not null"`
	Name          string         `json:"name"`
	Aliases       []string       `json:"aliases" gorm:"serializer:json"`
	EngineID      string         `json:"engine_id" gorm:"primaryKey"`
	HasPrivateKey bool           `json:"has_private_key"`
	Algorithm     string         `json:"algorithm"`
	Size          int            `json:"size"`
	PublicKey     string         `json:"public_key"`
	CreationTS    time.Time      `json:"creation_ts"`
	Tags          []string       `json:"tags" gorm:"serializer:json"`
	Metadata      map[string]any `json:"metadata" gorm:"serializer:json"`
}

func (k *Key) AfterFind(tx *gorm.DB) (err error) {
	keyType := "public"
	if k.HasPrivateKey {
		keyType = "private"
	}

	k.PKCS11URI = fmt.Sprintf("pkcs11:token-id=%s;id=%s;type=%s", k.EngineID, k.KeyID, keyType)
	return nil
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
