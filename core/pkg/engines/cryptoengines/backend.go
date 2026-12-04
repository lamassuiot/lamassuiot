package cryptoengines

import (
	"context"
	"crypto"
	"errors"
	"slices"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
)

// KeyRef points at one key in one backend.
type KeyRef struct {
	// ID is the object's KMIP Unique Identifier (a UUID), assigned by the KMS before it calls the backend.
	ID string
	// EngineKeyID is the backend's own reference to the key, returned by Generate and Import and opaque to the KMS,
	// which stores it and hands it back to Load and Destroy: the engine's digest name for a legacy engine; the
	// provider's identifier (an ARN, a KID, a CKA_ID, a path) for a native one.
	EngineKeyID string
	ObjectType  kmip.ObjectType
	Algorithm   kmip.CryptographicAlgorithm
	Length      int // RSA modulus bits, EC curve bits, AES key bits
}

// ErrIDRequired is returned by Generate and Import when the spec has no ID: the KMS assigns it first.
var ErrIDRequired = errors.New("the KMS must assign the object id")

// GenerateSpec describes a key to generate.
type GenerateSpec struct {
	ID         string          // required: the object's id, assigned by the KMS
	ObjectType kmip.ObjectType // PrivateKey: the private half of a key pair
	Algorithm  kmip.CryptographicAlgorithm
	Length     int
}

// ImportSpec describes a key to import.
type ImportSpec struct {
	ID         string // required: the object's id, assigned by the KMS
	ObjectType kmip.ObjectType
	Private    crypto.PrivateKey // *rsa.PrivateKey or *ecdsa.PrivateKey
}

// Capability is one operation a backend can do with keys of an algorithm and one of the listed lengths.
type Capability struct {
	Operation kmip.Operation
	Algorithm kmip.CryptographicAlgorithm
	Lengths   []int
}

// Capabilities lists what a backend can do.
type Capabilities struct {
	Items []Capability
}

// Supports reports whether the backend can do op with a key of algorithm alg and the given length.
func (c Capabilities) Supports(op kmip.Operation, alg kmip.CryptographicAlgorithm, length int) bool {
	for _, item := range c.Items {
		if item.Operation == op && item.Algorithm == alg && slices.Contains(item.Lengths, length) {
			return true
		}
	}
	return false
}

// Backend is the contract between the KMS and a place that holds keys. What can be done with a loaded key is
// found by asserting its handle to a capability interface, such as Signer.
type Backend interface {
	Capabilities() Capabilities
	Generate(ctx context.Context, spec GenerateSpec) (KeyHandle, error)
	Import(ctx context.Context, spec ImportSpec) (KeyHandle, error)
	Load(ctx context.Context, ref KeyRef) (KeyHandle, error)
	Destroy(ctx context.Context, ref KeyRef) error
}
