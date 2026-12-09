// Package softkeys is the native cryptoengines.Backend of the engines that keep keys as secrets: the key is generated
// in the KMS process and stored as PEM in a SecretStore (a directory, Vault KV2, AWS or Azure secrets). Each engine
// supplies only its SecretStore (N1, docs/superpowers/specs/kmip-21/0n-n1-n2-native-backends.md).
package softkeys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/software"
	"github.com/sirupsen/logrus"
)

var (
	// ErrNotFound is wrapped by a SecretStore when it does not hold a reference.
	ErrNotFound = errors.New("secret not found")
	// ErrUnsupported is returned for what the backend does not do: objects other than private and symmetric keys,
	// algorithms other than RSA, ECDSA and AES, and lengths the engine does not declare.
	ErrUnsupported = errors.New("unknown or unsupported algorithm")
)

// SecretStore keeps keys in a provider: PEM for private keys, the record of C4 D5 for AES keys. A store treats the
// bytes as opaque.
type SecretStore interface {
	// Put stores pem under name, which must not exist yet, and returns the provider's reference to it.
	Put(ctx context.Context, name string, pem []byte) (ref string, err error)
	// Get returns the PEM stored at ref: a reference returned by Put, or the name of a key stored before N1. A missing
	// ref is reported with an error that wraps ErrNotFound.
	Get(ctx context.Context, ref string) ([]byte, error)
	// Delete removes ref so that it cannot be recovered, as far as the provider allows. A missing ref is reported with
	// an error that wraps ErrNotFound. Delete must find ref exactly as Get does.
	Delete(ctx context.Context, ref string) error
}

var curves = map[int]elliptic.Curve{
	224: elliptic.P224(),
	256: elliptic.P256(),
	384: elliptic.P384(),
	521: elliptic.P521(),
}

// Backend implements cryptoengines.Backend over a SecretStore. The method names do not collide with those of
// cryptoengines.CryptoEngine, so an engine embeds it and keeps its CryptoEngine methods.
type Backend struct {
	store  SecretStore
	caps   cryptoengines.Capabilities
	soft   *software.SoftwareCryptoEngine
	logger *logrus.Entry
}

var _ cryptoengines.Backend = (*Backend)(nil)

// New returns a Backend that stores keys in store and does what caps lists.
func New(store SecretStore, caps cryptoengines.Capabilities, logger *logrus.Entry) *Backend {
	return &Backend{store: store, caps: caps, soft: software.NewSoftwareCryptoEngine(logger), logger: logger}
}

func (b *Backend) Capabilities() cryptoengines.Capabilities { return b.caps }

// Generate creates the key in process, with the Lamassu entropy source, and stores it under spec.ID.
func (b *Backend) Generate(ctx context.Context, spec cryptoengines.GenerateSpec) (cryptoengines.KeyHandle, error) {
	if spec.ID == "" {
		return nil, cryptoengines.ErrIDRequired
	}
	if spec.ObjectType == kmip.SymmetricKey {
		return b.generateAES(ctx, spec)
	}
	if spec.ObjectType != kmip.PrivateKey || !b.caps.Supports(kmip.OpCreateKeyPair, spec.Algorithm, spec.Length) {
		return nil, ErrUnsupported
	}

	var (
		key crypto.Signer
		err error
	)
	switch spec.Algorithm {
	case kmip.RSA:
		_, key, err = b.soft.CreateRSAPrivateKey(ctx, spec.Length)
	case kmip.ECDSA:
		curve, ok := curves[spec.Length]
		if !ok {
			return nil, ErrUnsupported
		}
		_, key, err = b.soft.CreateECDSAPrivateKey(ctx, curve)
	default:
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, err
	}
	return b.put(ctx, spec.ID, spec.Algorithm, spec.Length, key)
}

// Import stores spec.Private under spec.ID.
func (b *Backend) Import(ctx context.Context, spec cryptoengines.ImportSpec) (cryptoengines.KeyHandle, error) {
	if spec.ID == "" {
		return nil, cryptoengines.ErrIDRequired
	}
	if spec.ObjectType != kmip.PrivateKey {
		return nil, ErrUnsupported
	}

	var (
		alg    kmip.CryptographicAlgorithm
		length int
		key    crypto.Signer
	)
	switch k := spec.Private.(type) {
	case *rsa.PrivateKey:
		alg, length, key = kmip.RSA, k.N.BitLen(), k
	case *ecdsa.PrivateKey:
		alg, length, key = kmip.ECDSA, k.Params().BitSize, k
	default:
		return nil, ErrUnsupported
	}
	if !b.caps.Supports(kmip.OpRegister, alg, length) {
		return nil, ErrUnsupported
	}
	return b.put(ctx, spec.ID, alg, length, key)
}

func (b *Backend) put(ctx context.Context, id string, alg kmip.CryptographicAlgorithm, length int, key crypto.Signer) (cryptoengines.KeyHandle, error) {
	pemBytes, err := marshalPEM(key)
	if err != nil {
		return nil, err
	}
	ref, err := b.store.Put(ctx, id, pemBytes)
	if err != nil {
		return nil, fmt.Errorf("could not store key %s: %w", id, err)
	}
	return &signerHandle{
		ref:    cryptoengines.KeyRef{ID: id, EngineKeyID: ref, ObjectType: kmip.PrivateKey, Algorithm: alg, Length: length},
		Signer: key,
	}, nil
}

// Load and Destroy only accept private and symmetric keys: a reference to anything else that carries the engine
// reference of a key must not reach it. Load checks that the stored key is of the kind the reference names: a PEM
// never loads as a symmetric key, a record never as a private key.

func (b *Backend) Load(ctx context.Context, ref cryptoengines.KeyRef) (cryptoengines.KeyHandle, error) {
	if ref.ObjectType != kmip.PrivateKey && ref.ObjectType != kmip.SymmetricKey {
		return nil, ErrUnsupported
	}
	stored, err := b.store.Get(ctx, ref.EngineKeyID)
	if err != nil {
		return nil, err
	}
	if ref.ObjectType == kmip.SymmetricKey {
		key, err := parseAESRecord(stored, ref) // a fresh copy: stored belongs to the store and is not zeroed here
		if err != nil {
			return nil, fmt.Errorf("could not load key %s: %w", ref.ID, err)
		}
		return &aesHandle{ref: ref, key: key}, nil
	}
	if isRecord(stored) {
		return nil, fmt.Errorf("could not load key %s: the stored key is not a private key", ref.ID)
	}
	pemBytes := stored
	key, err := b.soft.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("could not parse key %s: %w", ref.ID, err)
	}
	return &signerHandle{ref: ref, Signer: key}, nil
}

// Destroy deletes the material. It is idempotent: when the store no longer holds the reference, the key cannot be
// loaded either (Delete finds it as Get does), so Destroy succeeds and logs a warning (N1 D13).
func (b *Backend) Destroy(ctx context.Context, ref cryptoengines.KeyRef) error {
	if ref.ObjectType != kmip.PrivateKey && ref.ObjectType != kmip.SymmetricKey {
		return ErrUnsupported
	}
	err := b.store.Delete(ctx, ref.EngineKeyID)
	if errors.Is(err, ErrNotFound) {
		chelpers.ConfigureLogger(ctx, b.logger).Warnf("key %s: its material was already gone, Destroy completes", ref.ID)
		return nil
	}
	return err
}

// marshalPEM encodes key as PEM PKCS#8, the format every secret store keeps (N1 D5).
func marshalPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// signerHandle is a private key loaded from the store and the reference it was loaded with.
type signerHandle struct {
	ref cryptoengines.KeyRef
	crypto.Signer
}

var _ cryptoengines.Signer = (*signerHandle)(nil)

func (h *signerHandle) Ref() cryptoengines.KeyRef { return h.ref }
