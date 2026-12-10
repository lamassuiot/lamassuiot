package models

import "time"

// Metadata keys of the marks the server keeps on keys and certificates.
const (
	CryptoMarkDeprecatedKey      = "lamassu.io/crypto/deprecated"
	CryptoMarkSystemCompliantKey = "lamassu.io/crypto/system-compliant"
)

// AlgorithmRule names a key family and, optionally, a size threshold or an exact list of sizes (never both). The same
// shape is a deny rule in the system policy and an allow rule in a crypto profile.
type AlgorithmRule struct {
	Algorithm string `json:"algorithm" mapstructure:"algorithm"`
	MinSize   int    `json:"min_size,omitempty" mapstructure:"min_size"`
	Sizes     []int  `json:"sizes,omitempty" mapstructure:"sizes"`
}

// CryptoPolicy is the effective system crypto policy served by the KMS.
type CryptoPolicy struct {
	RestrictedAlgorithms []AlgorithmRule `json:"restricted_algorithms"`
	AESModes             AESModes        `json:"aes_modes"`
	Hash                 string          `json:"hash"`
	Baseline             string          `json:"baseline"`
}

// AESModes turns on the AES compatibility modes. Both are off by default: AES-GCM is the only mode a default deployment
// offers.
type AESModes struct {
	AllowECB bool `json:"allow_ecb" mapstructure:"allow_ecb"`
	AllowCBC bool `json:"allow_cbc" mapstructure:"allow_cbc"`
}

// CryptoProfile is a named allow-list used by key creation and issuance profiles.
type CryptoProfile struct {
	ID                string          `json:"id" gorm:"primaryKey"`
	Name              string          `json:"name"`
	Description       string          `json:"description"`
	AllowedAlgorithms []AlgorithmRule `json:"allowed_algorithms" gorm:"serializer:json;type:jsonb"`
	// BlockedRules lists the allowed rules the system policy currently restricts. Computed, never stored.
	BlockedRules []AlgorithmRule `json:"blocked_rules" gorm:"-"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// CryptoPolicyState records the policy a service last applied to the marks of its objects.
type CryptoPolicyState struct {
	PolicyHash string    `gorm:"column:policy_hash"`
	Baseline   string    `gorm:"column:baseline"`
	AppliedAt  time.Time `gorm:"column:applied_at"`
}
