package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// When storing the object proves that no row was written (a unique constraint), the KMS destroys the material a native
// backend just stored under the new id, so no orphan is left (N1 D10).
func TestCreateKeyDestroysTheMaterialWhenNoRowWasWritten(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, repo := newTestKMS(t, "spy-1", engine)
	repo.insertErr = errs.ErrKeyNameExists

	_, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	assert.ErrorIs(t, err, errs.ErrKeyNameExists)

	assert.Equal(t, []string{"Generate", "Destroy"}, engine.calls)
	assert.Empty(t, engine.keys, "the generated key is destroyed")
}

func TestImportKeyDestroysTheMaterialWhenNoRowWasWritten(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, repo := newTestKMS(t, "spy-1", engine)
	repo.insertErr = errs.ErrKeyAlreadyExists

	_, err := svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: newECDSAKey(t), Name: "k"})
	assert.ErrorIs(t, err, errs.ErrKeyAlreadyExists)

	assert.Equal(t, []string{"Import", "Destroy"}, engine.calls)
	assert.Empty(t, engine.keys)
}

// Completing a public-only key is a write too: when it proves no row was written, the material is destroyed.
func TestImportKeyDestroysTheMaterialWhenThePairIsNotCompleted(t *testing.T) {
	for _, completeErr := range []error{errs.ErrKeyNameExists, errs.ErrKeyAlreadyExists} {
		t.Run(completeErr.Error(), func(t *testing.T) {
			engine, svc, key := importCompletingAPublicOnlyKey(t, completeErr)

			_, err := svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: key})
			assert.ErrorIs(t, err, completeErr)

			assert.Equal(t, []string{"Import", "Destroy"}, engine.calls)
			assert.Empty(t, engine.keys)
		})
	}
}

// Not found does not prove that no row was written: the store rereads the row after the commit and reports a row it
// cannot see as not found. The material is kept.
func TestImportKeyKeepsTheMaterialWhenTheStoreReportsNotFound(t *testing.T) {
	engine, svc, key := importCompletingAPublicOnlyKey(t, errs.ErrKeyNotFound)

	_, err := svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: key})
	assert.ErrorIs(t, err, errs.ErrKeyNotFound)

	assert.Equal(t, []string{"Import"}, engine.calls)
	assert.Len(t, engine.keys, 1)
}

// importCompletingAPublicOnlyKey prepares an import that completes a public-only key, whose CompletePair fails with
// completeErr.
func importCompletingAPublicOnlyKey(t *testing.T, completeErr error) (*spyBackendEngine, services.KMSService, *ecdsa.PrivateKey) {
	t.Helper()
	engine := newSpyBackendEngine()
	svc, repo := newTestKMS(t, "spy-1", engine)
	key := newECDSAKey(t)
	publicKey, digest := storedPublicKey(t, key)
	repo.add(&models.Key{ID: seededID, Digest: digest, EngineID: "spy-1", Algorithm: "ECDSA", Size: 256, PublicKey: publicKey})
	repo.completeErr = completeErr
	return engine, svc, key
}

// Any other storage error may hide a commit: the KMS keeps the material, which a committed row may reference.
func TestCreateKeyKeepsTheMaterialWhenTheWriteMayHaveCommitted(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, repo := newTestKMS(t, "spy-1", engine)
	repo.insertErr = errors.New("connection reset by peer")

	_, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	require.Error(t, err)

	assert.Equal(t, []string{"Generate"}, engine.calls)
	assert.Len(t, engine.keys, 1)
}

// A legacy engine names keys by digest, so its reference may belong to a committed row (two concurrent imports of one
// key): the KMS never destroys behind the legacy adapter.
func TestCreateKeyKeepsTheMaterialOfALegacyEngine(t *testing.T) {
	engine := &creatingNamedKeysEngine{namedKeysEngine: namedKeysEngine{keys: map[string]crypto.Signer{}}}
	svc, repo := newTestKMS(t, "named-1", engine)
	repo.insertErr = errs.ErrKeyNameExists

	_, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	assert.ErrorIs(t, err, errs.ErrKeyNameExists)

	assert.Zero(t, engine.deletes)
	assert.Len(t, engine.keys, 1)
}

func newECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// creatingNamedKeysEngine is a namedKeysEngine that also creates ECDSA P-256 keys and counts deletions.
type creatingNamedKeysEngine struct {
	namedKeysEngine
	deletes int
}

func (e *creatingNamedKeysEngine) GetEngineConfig() models.CryptoEngineInfo {
	return models.CryptoEngineInfo{Provider: "named", Type: models.Golang, SupportedKeyTypes: []models.SupportedKeyTypeInfo{
		{Type: models.KeyType(x509.ECDSA), Sizes: []int{256}},
	}}
}

func (e *creatingNamedKeysEngine) CreateECDSAPrivateKey(context.Context, elliptic.Curve) (string, crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	name := fmt.Sprintf("digest-%d", len(e.keys))
	e.keys[name] = key
	return name, key, nil
}

func (e *creatingNamedKeysEngine) DeleteKey(context.Context, string) error {
	e.deletes++
	return nil
}
