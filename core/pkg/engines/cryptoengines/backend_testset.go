package cryptoengines

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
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

// SharedSymmetricBackendTests returns the tests a Backend that holds AES keys must pass (C4). modes lists the block
// cipher modes the engine implements beyond GCM, which every such engine has.
func SharedSymmetricBackendTests(modes ...kmip.BlockCipherMode) []BackendTest {
	tests := []BackendTest{
		{"GenerateAES128", symmetricTestGenerate(128)},
		{"GenerateAES192", symmetricTestGenerate(192)},
		{"GenerateAES256", symmetricTestGenerate(256)},
		{"GCMRoundTrip", symmetricTestGCMRoundTrip},
		{"GCMWrongAAD", symmetricTestGCMTampered(func(out *CipherOut, aad *[]byte) { *aad = []byte("other context") })},
		{"GCMFlippedCiphertext", symmetricTestGCMTampered(func(out *CipherOut, _ *[]byte) { out.Ciphertext[0] ^= 1 })},
		{"GCMFlippedTag", symmetricTestGCMTampered(func(out *CipherOut, _ *[]byte) { out.Tag[0] ^= 1 })},
		{"GCMFlippedIV", symmetricTestGCMTampered(func(out *CipherOut, _ *[]byte) { out.IV[0] ^= 1 })},
		{"GCMFreshIVEachTime", symmetricTestFreshIV},
		{"LoadDecryptsWhatGenerateEncrypted", symmetricTestLoad},
		{"DestroySymmetric", symmetricTestDestroy},
		{"DestroySymmetricTwice", symmetricTestDestroyTwice},
		{"SymmetricRefIsNotAPrivateKey", symmetricTestWrongObjectType},
		{"CapabilitiesListAES", symmetricTestCapabilities},
	}
	for _, m := range modes {
		tests = append(tests, BackendTest{m.String() + "RoundTrip", symmetricTestBlockRoundTrip(m)})
	}
	if slices.Contains(modes, kmip.ModeECB) {
		tests = append(tests, BackendTest{"ECBPartialBlockWithoutPadding", symmetricTestPartialBlock})
	}
	return tests
}

var gcmParams = cryptopolicy.Params{Mode: kmip.ModeGCM, Padding: kmip.PaddingNone, TagLen: 16}

func generateCipher(t *testing.T, b Backend, length int) SymmetricCipher {
	t.Helper()
	h, err := b.Generate(context.Background(), GenerateSpec{ID: testObjectID(t), ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: length})
	require.NoError(t, err)
	c, ok := h.(SymmetricCipher)
	require.True(t, ok, "an AES handle implements SymmetricCipher")
	return c
}

func symmetricTestGenerate(length int) func(t *testing.T, b Backend) {
	return func(t *testing.T, b Backend) {
		c := generateCipher(t, b, length)
		defer Close(c)
		ref := c.Ref()
		assert.Equal(t, kmip.SymmetricKey, ref.ObjectType)
		assert.Equal(t, kmip.AES, ref.Algorithm)
		assert.Equal(t, length, ref.Length)
		assert.NotEmpty(t, ref.EngineKeyID)
	}
}

func symmetricTestGCMRoundTrip(t *testing.T, b Backend) {
	c := generateCipher(t, b, 256)
	defer Close(c)
	ctx := context.Background()
	out, err := c.Encrypt(ctx, gcmParams, []byte("telemetry"), []byte("device-1"))
	require.NoError(t, err)
	assert.Len(t, out.IV, 12)
	assert.Len(t, out.Tag, 16)
	assert.NotEqual(t, []byte("telemetry"), out.Ciphertext)
	plain, err := c.Decrypt(ctx, gcmParams, out, []byte("device-1"))
	require.NoError(t, err)
	assert.Equal(t, []byte("telemetry"), plain)
}

func symmetricTestGCMTampered(tamper func(out *CipherOut, aad *[]byte)) func(t *testing.T, b Backend) {
	return func(t *testing.T, b Backend) {
		c := generateCipher(t, b, 128)
		defer Close(c)
		ctx := context.Background()
		out, err := c.Encrypt(ctx, gcmParams, []byte("telemetry"), []byte("device-1"))
		require.NoError(t, err)
		aad := []byte("device-1")
		tamper(&out, &aad)
		_, err = c.Decrypt(ctx, gcmParams, out, aad)
		assert.ErrorIs(t, err, ErrAuthentication)
	}
}

func symmetricTestFreshIV(t *testing.T, b Backend) {
	c := generateCipher(t, b, 128)
	defer Close(c)
	first, err := c.Encrypt(context.Background(), gcmParams, []byte("same"), nil)
	require.NoError(t, err)
	second, err := c.Encrypt(context.Background(), gcmParams, []byte("same"), nil)
	require.NoError(t, err)
	assert.NotEqual(t, first.IV, second.IV)
	assert.NotEqual(t, first.Ciphertext, second.Ciphertext)
}

func symmetricTestLoad(t *testing.T, b Backend) {
	c := generateCipher(t, b, 192)
	out, err := c.Encrypt(context.Background(), gcmParams, []byte("persisted"), nil)
	require.NoError(t, err)
	ref := c.Ref()
	Close(c)

	h, err := b.Load(context.Background(), ref)
	require.NoError(t, err)
	defer Close(h)
	loaded, ok := h.(SymmetricCipher)
	require.True(t, ok)
	plain, err := loaded.Decrypt(context.Background(), gcmParams, out, nil)
	require.NoError(t, err)
	assert.Equal(t, []byte("persisted"), plain)
}

func symmetricTestDestroy(t *testing.T, b Backend) {
	c := generateCipher(t, b, 128)
	ref := c.Ref()
	Close(c)
	require.NoError(t, b.Destroy(context.Background(), ref))
	_, err := b.Load(context.Background(), ref)
	assert.Error(t, err)
}

func symmetricTestDestroyTwice(t *testing.T, b Backend) {
	c := generateCipher(t, b, 128)
	ref := c.Ref()
	Close(c)
	require.NoError(t, b.Destroy(context.Background(), ref))
	assert.NoError(t, b.Destroy(context.Background(), ref), "Destroy is idempotent (N1 D13)")
}

// A reference never loads another kind of key: the AES reference presented as a private key is refused.
func symmetricTestWrongObjectType(t *testing.T, b Backend) {
	c := generateCipher(t, b, 128)
	ref := c.Ref()
	Close(c)
	ref.ObjectType = kmip.PrivateKey
	ref.Algorithm = kmip.ECDSA
	ref.Length = 256
	_, err := b.Load(context.Background(), ref)
	assert.Error(t, err)
}

func symmetricTestCapabilities(t *testing.T, b Backend) {
	caps := b.Capabilities()
	for _, op := range []kmip.Operation{kmip.OpCreate, kmip.OpEncrypt, kmip.OpDecrypt} {
		assert.True(t, caps.Supports(op, kmip.AES, 128), op.String())
		assert.True(t, caps.Supports(op, kmip.AES, 256), op.String())
	}
}

func symmetricTestBlockRoundTrip(mode kmip.BlockCipherMode) func(t *testing.T, b Backend) {
	return func(t *testing.T, b Backend) {
		c := generateCipher(t, b, 128)
		defer Close(c)
		ctx := context.Background()
		for _, padding := range []kmip.PaddingMethod{kmip.PaddingNone, kmip.PaddingPKCS5} {
			plaintext := []byte("sixteen byte msg")
			if padding == kmip.PaddingPKCS5 {
				plaintext = []byte("any length")
			}
			p := cryptopolicy.Params{Mode: mode, Padding: padding}
			out, err := c.Encrypt(ctx, p, plaintext, nil)
			require.NoError(t, err, padding.String())
			assert.Empty(t, out.Tag)
			if mode == kmip.ModeCBC {
				assert.Len(t, out.IV, 16, "the backend generates the CBC IV when none is given")
			} else {
				assert.Empty(t, out.IV)
			}
			plain, err := c.Decrypt(ctx, p, out, nil)
			require.NoError(t, err, padding.String())
			assert.Equal(t, plaintext, plain)
		}
	}
}

func symmetricTestPartialBlock(t *testing.T, b Backend) {
	c := generateCipher(t, b, 128)
	defer Close(c)
	_, err := c.Encrypt(context.Background(), cryptopolicy.Params{Mode: kmip.ModeECB, Padding: kmip.PaddingNone}, make([]byte, 15), nil)
	assert.ErrorIs(t, err, ErrDataLength)
}
