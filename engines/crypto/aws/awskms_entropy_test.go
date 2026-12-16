package aws

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/entropy"
	"github.com/stretchr/testify/require"
)

type constantSource struct{}

func (constantSource) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 0x5A
	}
	return len(b), nil
}

// OAEP is randomized by its seed, so it is deterministic only if the seed comes from the injected source.
func TestWrappingKeyMaterialComesFromTheConfiguredEntropySource(t *testing.T) {
	ctx := context.Background()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	defer entropy.SetSource(constantSource{})()

	a, err := encryptWithRSAOAEP(ctx, []byte("msg"), der)
	require.NoError(t, err)
	b, err := encryptWithRSAOAEP(ctx, []byte("msg"), der)
	require.NoError(t, err)
	require.Equal(t, a, b)

	k1, err := newWrappingKey(ctx)
	require.NoError(t, err)
	k2, err := newWrappingKey(ctx)
	require.NoError(t, err)
	require.Equal(t, k1, k2)
	require.Len(t, k1, 32)
}
