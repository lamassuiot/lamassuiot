package models

import "encoding/json"

type IssuanceProfile struct {
	ID          string `json:"id" gorm:"primaryKey"`
	Name        string `json:"name"`
	Description string `json:"description"`

	Validity Validity `json:"validity" gorm:"embedded;embeddedPrefix:validity_"`
	SignAsCA bool     `json:"sign_as_ca"`

	HonorKeyUsage bool         `json:"honor_key_usage"`
	KeyUsage      X509KeyUsage `json:"key_usage" gorm:"type:text;serializer:json"`

	HonorExtendedKeyUsages bool              `json:"honor_extended_key_usages"`
	ExtendedKeyUsages      []X509ExtKeyUsage `json:"extended_key_usages" gorm:"type:text;serializer:json"`

	HonorSubject bool    `json:"honor_subject"`
	Subject      Subject `json:"subject" gorm:"embedded;embeddedPrefix:subject_"`

	HonorExtensions bool `json:"honor_extensions"`

	// CryptoProfileID names the crypto profile (kms) the public key of every certificate issued with this profile must
	// satisfy, after the system crypto policy. Nil: no profile check.
	CryptoProfileID *string `json:"crypto_profile_id" gorm:"column:crypto_profile_id"`
	// LegacyCryptoEnforcement receives the 3.8 crypto_enforcement block of a client that still sends it. It is never
	// stored nor returned: the server logs a warning and drops it (see DropLegacyCryptoEnforcement).
	LegacyCryptoEnforcement json.RawMessage `json:"crypto_enforcement,omitempty" gorm:"-"`
}

// DropLegacyCryptoEnforcement clears the 3.8 crypto_enforcement block and reports whether the request carried one.
func (p *IssuanceProfile) DropLegacyCryptoEnforcement() bool {
	if p == nil || len(p.LegacyCryptoEnforcement) == 0 {
		return false
	}
	p.LegacyCryptoEnforcement = nil
	return true
}
