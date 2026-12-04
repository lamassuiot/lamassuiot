package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/stretchr/testify/require"
)

// namedKeysEngine is a CryptoEngine (no native Backend: the KMS wraps it with the legacy adapter) that holds keys by
// name. Only what signing needs is implemented.
type namedKeysEngine struct {
	cryptoengines.CryptoEngine
	keys map[string]crypto.Signer
}

func (e *namedKeysEngine) GetPrivateKeyByID(_ context.Context, name string) (crypto.Signer, error) {
	if key, ok := e.keys[name]; ok {
		return key, nil
	}
	return nil, errors.New("key not found")
}

// newNamedKey returns a key pair, its public key as the KMS stores it, and the SHA-256 of its
// SubjectPublicKeyInfo.
func newNamedKey(t *testing.T) (crypto.Signer, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	digest := sha256.Sum256(spki)
	return key, base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})), hex.EncodeToString(digest[:])
}
