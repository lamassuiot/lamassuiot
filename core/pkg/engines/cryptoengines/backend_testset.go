package cryptoengines

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BackendTest is one test every Backend implementation must pass.
type BackendTest struct {
	Name string
	Fn   func(t *testing.T, b Backend)
}

// SharedBackendTests returns the tests every Backend must pass. Engine test suites run them on their engine,
// natively or wrapped by the legacy adapter.
func SharedBackendTests() []BackendTest {
	return []BackendTest{
		{"GenerateRSA2048", backendTestGenerate(kmip.RSA, 2048)},
		{"GenerateECDSAP256", backendTestGenerate(kmip.ECDSA, 256)},
		{"ImportECDSAP256", backendTestImportECDSA},
		{"LoadAndSignRSA", backendTestLoadAndSignRSA},
		{"LoadAndSignECDSA", backendTestLoadAndSignECDSA},
		{"Destroy", backendTestDestroy},
		{"LoadUnknown", backendTestLoadUnknown},
		{"LoadAndDestroyOnlyPrivateKeys", backendTestOnlyPrivateKeys},
		{"CapabilitiesListSigningKeys", backendTestCapabilities},
	}
}

// SharedNativeBackendTests returns the tests a native Backend must pass on top of SharedBackendTests: rules that the
// legacy adapter cannot keep, because they depend on how the engine stores and destroys keys (N1, N2).
func SharedNativeBackendTests() []BackendTest {
	return []BackendTest{
		{"DestroyTwice", backendTestDestroyTwice},
		{"GenerateTwiceWithOneID", backendTestGenerateTwiceWithOneID},
	}
}

// testObjectID returns a fresh random UUID v4, as the KMS assigns one to every object.
func testObjectID(t *testing.T) string {
	t.Helper()
	return uuid.NewString()
}

func generateSigner(t *testing.T, b Backend, alg kmip.CryptographicAlgorithm, length int) Signer {
	t.Helper()
	h, err := b.Generate(context.Background(), GenerateSpec{ID: testObjectID(t), ObjectType: kmip.PrivateKey, Algorithm: alg, Length: length})
	require.NoError(t, err)
	signer, ok := h.(Signer)
	require.True(t, ok, "a private key handle must be a Signer")
	return signer
}

// A generated key keeps the id the KMS gave it and comes back with the backend's own reference, which loads it.
func backendTestGenerate(alg kmip.CryptographicAlgorithm, length int) func(t *testing.T, b Backend) {
	return func(t *testing.T, b Backend) {
		id := testObjectID(t)
		h, err := b.Generate(context.Background(), GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: alg, Length: length})
		require.NoError(t, err)
		signer, ok := h.(Signer)
		require.True(t, ok, "a private key handle must be a Signer")
		ref := signer.Ref()
		assert.Equal(t, id, ref.ID)
		assert.NotEmpty(t, ref.EngineKeyID)
		assert.Equal(t, kmip.PrivateKey, ref.ObjectType)
		assert.Equal(t, alg, ref.Algorithm)
		assert.Equal(t, length, ref.Length)

		loaded, err := b.Load(context.Background(), KeyRef{ID: id, EngineKeyID: ref.EngineKeyID, ObjectType: kmip.PrivateKey, Algorithm: alg, Length: length})
		require.NoError(t, err)
		assert.Equal(t, signer.Public(), loaded.(Signer).Public())
	}
}

func backendTestImportECDSA(t *testing.T, b Backend) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	id := testObjectID(t)
	h, err := b.Import(context.Background(), ImportSpec{ID: id, ObjectType: kmip.PrivateKey, Private: key})
	require.NoError(t, err)
	assert.Equal(t, id, h.Ref().ID)
	assert.NotEmpty(t, h.Ref().EngineKeyID)
	assert.Equal(t, kmip.ECDSA, h.Ref().Algorithm)
	assert.Equal(t, 256, h.Ref().Length)
	assert.True(t, key.PublicKey.Equal(h.(Signer).Public()))
}

func backendTestLoadAndSignRSA(t *testing.T, b Backend) {
	created := generateSigner(t, b, kmip.RSA, 2048)
	h, err := b.Load(context.Background(), created.Ref())
	require.NoError(t, err)
	signer, ok := h.(Signer)
	require.True(t, ok)

	digest := sha256.Sum256([]byte("lamassu"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.NoError(t, rsa.VerifyPKCS1v15(created.Public().(*rsa.PublicKey), crypto.SHA256, digest[:], sig))
}

func backendTestLoadAndSignECDSA(t *testing.T, b Backend) {
	created := generateSigner(t, b, kmip.ECDSA, 256)
	h, err := b.Load(context.Background(), created.Ref())
	require.NoError(t, err)
	signer, ok := h.(Signer)
	require.True(t, ok)

	digest := sha256.Sum256([]byte("lamassu"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(created.Public().(*ecdsa.PublicKey), digest[:], sig))
}

// backendTestDestroy is the rule KMIP Destroy relies on (C3): after Destroy the material is rendered inaccessible, so the
// key no longer loads. Engines that soft-delete (vault-kv2, the cloud secret stores, azure-kv) pass it while the material
// is still recoverable from the provider; making it unrecoverable is the native track (N).
func backendTestDestroy(t *testing.T, b Backend) {
	created := generateSigner(t, b, kmip.ECDSA, 256)
	require.NoError(t, b.Destroy(context.Background(), created.Ref()))

	_, err := b.Load(context.Background(), created.Ref())
	assert.Error(t, err)
}

// Destroy is idempotent (N1 D13): once the material is gone, a second Destroy succeeds, so a retried KMIP Destroy
// reaches Destroyed; the key still does not load.
func backendTestDestroyTwice(t *testing.T, b Backend) {
	created := generateSigner(t, b, kmip.ECDSA, 256)
	require.NoError(t, b.Destroy(context.Background(), created.Ref()))
	require.NoError(t, b.Destroy(context.Background(), created.Ref()))

	_, err := b.Load(context.Background(), created.Ref())
	assert.Error(t, err)
}

// A native backend stores a key under the id the KMS gave it and never overwrites one (N1 D3): a second Generate with
// the same id fails and the first key stays as it was.
func backendTestGenerateTwiceWithOneID(t *testing.T, b Backend) {
	first := generateSigner(t, b, kmip.ECDSA, 256)

	_, err := b.Generate(context.Background(), GenerateSpec{ID: first.Ref().ID, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.Error(t, err)

	loaded, err := b.Load(context.Background(), first.Ref())
	require.NoError(t, err)
	assert.Equal(t, first.Public(), loaded.(Signer).Public())
}

// Load and Destroy only accept private keys: a reference to anything else that carries the engine reference of a
// private key must not reach it.
func backendTestOnlyPrivateKeys(t *testing.T, b Backend) {
	created := generateSigner(t, b, kmip.ECDSA, 256)
	public := created.Ref()
	public.ObjectType = kmip.PublicKey

	_, err := b.Load(context.Background(), public)
	assert.Error(t, err)
	assert.Error(t, b.Destroy(context.Background(), public))

	_, err = b.Load(context.Background(), created.Ref())
	assert.NoError(t, err, "the private key survives a Destroy of its public half")
}

func backendTestLoadUnknown(t *testing.T, b Backend) {
	_, err := b.Load(context.Background(), KeyRef{ID: testObjectID(t), EngineKeyID: "0000000000000000000000000000000000000000000000000000000000000000", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	assert.Error(t, err)
}

// Every engine creates and signs with at least RSA 2048 or ECDSA P-256 keys, and says so.
func backendTestCapabilities(t *testing.T, b Backend) {
	caps := b.Capabilities()
	assert.True(t, caps.Supports(kmip.OpCreateKeyPair, kmip.RSA, 2048) || caps.Supports(kmip.OpCreateKeyPair, kmip.ECDSA, 256))
	for _, item := range caps.Items {
		if item.Operation != kmip.OpCreateKeyPair {
			continue
		}
		for _, length := range item.Lengths {
			assert.True(t, caps.Supports(kmip.OpSign, item.Algorithm, length), "%s %d can be created but not used to sign", item.Algorithm, length)
		}
	}
}
