package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// Re-importing the private key of a public-only key (the key of a deleted CA) completes the pair: the certificates
// that reference the public key get a key that can sign again (RFC-008 §7, C2 decision 12).
func TestImportKeyCompletesThePublicOnlyRow(t *testing.T) {
	ctx := context.Background()
	key := newECKey(t)
	pub, digest := storedPublicKey(t, key)
	repo := newMemKMSRepo()
	repo.add(&models.Key{ID: idOne, Digest: digest, PublicKey: pub, Name: "Root CA", Aliases: []string{"root"}, Algorithm: "ECDSA", Size: 256})
	engine := newSpyBackendEngine()
	svc := newTestKMSWith(t, repo, namedEngine{"e1", engine})

	pair, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: key, EngineID: "e1", Name: "ignored"})
	require.NoError(t, err)
	assert.Equal(t, []string{"Import"}, engine.calls)
	assert.True(t, pair.HasPrivateKey)
	assert.NotEqual(t, idOne, pair.ID, "the row is the pair now, under the private object's id")
	assert.Equal(t, idOne, pair.PublicKeyID)
	assert.Equal(t, "e1", pair.EngineID)
	assert.Equal(t, "Root CA", pair.Name, "the pair keeps the name of the public-only key")
	assert.Equal(t, []string{"root"}, pair.Aliases)

	_, err = svc.GetKey(ctx, services.GetKeyInput{Identifier: idOne})
	assert.ErrorIs(t, err, errs.ErrKeyNotFound, "the public half of a pair is not a REST row (D7)")
}

func TestImportKeyRejectsACopyInTheSameEngine(t *testing.T) {
	ctx := context.Background()
	key := newECKey(t)
	pub, digest := storedPublicKey(t, key)
	repo := newMemKMSRepo()
	repo.add(&models.Key{ID: idOne, Digest: digest, PublicKey: pub, EngineID: "e1", EngineKeyID: digest, HasPrivateKey: true, Algorithm: "ECDSA", Size: 256})
	e1, e2 := newSpyBackendEngine(), newSpyBackendEngine()
	svc := newTestKMSWith(t, repo, namedEngine{"e1", e1}, namedEngine{"e2", e2})

	_, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: key, EngineID: "e1"})
	assert.ErrorIs(t, err, errs.ErrKeyAlreadyExists)
	assert.Empty(t, e1.calls, "refused before the engine is called")

	other, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: key, EngineID: "e2"})
	require.NoError(t, err, "the same material in another engine is another key")
	assert.Equal(t, "e2", other.EngineID)
	assert.NotEqual(t, idOne, other.ID)
}

func TestImportKeyWithoutNameHasNone(t *testing.T) {
	svc, _ := newTestKMS(t, "e1", newSpyBackendEngine())
	key, err := svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: newECKey(t)})
	require.NoError(t, err)
	assert.Empty(t, key.Name)
}

func TestImportKeyGeneratedNameGetsSuffix(t *testing.T) {
	svc, _ := newTestKMS(t, "e1", newSpyBackendEngine())
	key, err := svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: newECKey(t), Name: "Key For CA CN=X (imported)"})
	require.NoError(t, err)
	assert.Equal(t, chelpers.SuffixKeyName("Key For CA CN=X (imported)", key.ID), key.Name)
}

func TestImportKeyKeepsInternalErrorsFromTheCaller(t *testing.T) {
	ctx := context.Background()
	const internal = "dial tcp 10.0.12.7:8200: arn:aws:kms:eu-west-1:123456789012:key/secret refused"

	t.Run("the storage fails to look the public key up", func(t *testing.T) {
		svc, repo := newTestKMS(t, "e1", newSpyBackendEngine())
		repo.selectErr = errors.New(internal)
		_, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: newECKey(t), EngineID: "e1"})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "10.0.12.7")
	})

	t.Run("the storage fails to complete the pair", func(t *testing.T) {
		svc, repo := newTestKMS(t, "e1", newSpyBackendEngine())
		key := newECKey(t)
		pub, digest := storedPublicKey(t, key)
		repo.add(&models.Key{ID: idOne, Digest: digest, PublicKey: pub, Algorithm: "ECDSA", Size: 256})
		repo.completeErr = errors.New(internal)
		_, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: key, EngineID: "e1"})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "10.0.12.7")
	})

	t.Run("a pair another import completed meanwhile is reported as already held", func(t *testing.T) {
		svc, repo := newTestKMS(t, "e1", newSpyBackendEngine())
		key := newECKey(t)
		pub, digest := storedPublicKey(t, key)
		repo.add(&models.Key{ID: idOne, Digest: digest, PublicKey: pub, Algorithm: "ECDSA", Size: 256})
		repo.completeErr = fmt.Errorf("%w: object_links_one_private_idx", errs.ErrKeyAlreadyExists)
		_, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: key, EngineID: "e1"})
		require.ErrorIs(t, err, errs.ErrKeyAlreadyExists)
		require.NotContains(t, err.Error(), "object_links", "the storage detail stays in the log")
	})

	t.Run("a row deleted during the import is still reported as not found", func(t *testing.T) {
		svc, repo := newTestKMS(t, "e1", newSpyBackendEngine())
		key := newECKey(t)
		pub, digest := storedPublicKey(t, key)
		repo.add(&models.Key{ID: idOne, Digest: digest, PublicKey: pub, Algorithm: "ECDSA", Size: 256})
		repo.completeErr = errs.ErrKeyNotFound
		_, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: key, EngineID: "e1"})
		require.ErrorIs(t, err, errs.ErrKeyNotFound)
	})
}
