package softkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memStore is a SecretStore in memory, with the rules every store keeps: Put refuses an existing name, and Get and
// Delete report a missing reference with ErrNotFound.
type memStore struct {
	mu      sync.Mutex
	secrets map[string][]byte
	puts    []string
	putErr  error
}

func newMemStore() *memStore { return &memStore{secrets: map[string][]byte{}} }

func (s *memStore) Put(_ context.Context, name string, pem []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts = append(s.puts, name)
	if s.putErr != nil {
		return "", s.putErr
	}
	if _, ok := s.secrets[name]; ok {
		return "", fmt.Errorf("secret %s already exists", name)
	}
	s.secrets[name] = pem
	return "ref-" + name, nil
}

func (s *memStore) Get(_ context.Context, ref string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, pem := range s.secrets {
		if ref == "ref-"+name || ref == name { // a reference from Put, or the name of a key stored before N1
			return pem, nil
		}
	}
	return nil, fmt.Errorf("secret %s: %w", ref, ErrNotFound)
}

func (s *memStore) Delete(_ context.Context, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.secrets {
		if ref == "ref-"+name || ref == name {
			delete(s.secrets, name)
			return nil
		}
	}
	return fmt.Errorf("secret %s: %w", ref, ErrNotFound)
}

func testEngineInfo() models.CryptoEngineInfo {
	return models.CryptoEngineInfo{SupportedKeyTypes: []models.SupportedKeyTypeInfo{
		{Type: models.KeyType(x509.RSA), Sizes: []int{2048, 3072}},
		{Type: models.KeyType(x509.ECDSA), Sizes: []int{256, 384}},
	}}
}

func newTestBackend(store SecretStore) *Backend {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	return New(store, cryptoengines.SigningCapabilities(testEngineInfo()), logrus.NewEntry(logger))
}

func TestSharedBackendTests(t *testing.T) {
	tests := append(cryptoengines.SharedBackendTests(), cryptoengines.SharedNativeBackendTests()...)
	for _, bt := range tests {
		t.Run(bt.Name, func(t *testing.T) { bt.Fn(t, newTestBackend(newMemStore())) })
	}
}

// Generate stores the key under the object id and returns the store's reference, without any rename (N1 D3).
func TestGenerateStoresUnderTheObjectID(t *testing.T) {
	store := newMemStore()
	b := newTestBackend(store)

	h, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-1", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	assert.Equal(t, []string{"obj-1"}, store.puts)
	assert.Equal(t, "ref-obj-1", h.Ref().EngineKeyID)
	assert.Len(t, store.secrets, 1)
	assert.Contains(t, string(store.secrets["obj-1"]), "-----BEGIN PRIVATE KEY-----", "stored as PEM PKCS#8 (N1 D5)")
}

func TestImportStoresUnderTheObjectID(t *testing.T) {
	store := newMemStore()
	b := newTestBackend(store)
	key := generateECDSA(t)

	h, err := b.Import(context.Background(), cryptoengines.ImportSpec{ID: "obj-2", ObjectType: kmip.PrivateKey, Private: key})
	require.NoError(t, err)

	assert.Equal(t, []string{"obj-2"}, store.puts)
	assert.Equal(t, "ref-obj-2", h.Ref().EngineKeyID)
	assert.True(t, key.PublicKey.Equal(h.(cryptoengines.Signer).Public()))
}

func TestGenerateAndImportNeedTheObjectID(t *testing.T) {
	b := newTestBackend(newMemStore())

	_, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	assert.ErrorIs(t, err, cryptoengines.ErrIDRequired)

	_, err = b.Import(context.Background(), cryptoengines.ImportSpec{ObjectType: kmip.PrivateKey, Private: generateECDSA(t)})
	assert.ErrorIs(t, err, cryptoengines.ErrIDRequired)
}

func TestGenerateRefusesWhatTheEngineDoesNotSupport(t *testing.T) {
	store := newMemStore()
	b := newTestBackend(store)

	for _, spec := range []cryptoengines.GenerateSpec{
		{ID: "a", ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 256},
		{ID: "b", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 521}, // not in the engine's sizes
		{ID: "c", ObjectType: kmip.PrivateKey, Algorithm: kmip.RSA, Length: 1024},
	} {
		_, err := b.Generate(context.Background(), spec)
		assert.ErrorIs(t, err, ErrUnsupported, "%+v", spec)
	}
	assert.Empty(t, store.puts)
}

func TestGenerateReturnsTheStoreError(t *testing.T) {
	store := newMemStore()
	store.putErr = errors.New("disk full")
	b := newTestBackend(store)

	_, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-3", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	assert.ErrorContains(t, err, "disk full")
}

// A key stored before N1 under its digest loads and is destroyed with that name as its reference (N1 D4).
func TestLegacyKeyLoadsAndIsDestroyed(t *testing.T) {
	store := newMemStore()
	key := generateECDSA(t)
	pem, err := marshalPEM(key)
	require.NoError(t, err)
	store.secrets["0f3a-digest"] = pem
	b := newTestBackend(store)

	ref := cryptoengines.KeyRef{ID: "obj-4", EngineKeyID: "0f3a-digest", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	h, err := b.Load(context.Background(), ref)
	require.NoError(t, err)
	assert.True(t, key.PublicKey.Equal(h.(cryptoengines.Signer).Public()))
	assert.Equal(t, ref, h.Ref())

	require.NoError(t, b.Destroy(context.Background(), ref))
	assert.Empty(t, store.secrets)
}

// Destroy only swallows "not found": any other store error fails it, so a key whose material is still there is never
// reported destroyed (N1 D13).
func TestDestroyFailsOnOtherStoreErrors(t *testing.T) {
	b := newTestBackend(failingDeleteStore{newMemStore()})
	err := b.Destroy(context.Background(), cryptoengines.KeyRef{ID: "x", EngineKeyID: "x", ObjectType: kmip.PrivateKey})
	assert.ErrorContains(t, err, "permission denied")
}

func generateECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

type failingDeleteStore struct{ *memStore }

func (failingDeleteStore) Delete(context.Context, string) error {
	return errors.New("permission denied")
}
