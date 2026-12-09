package softkeys

import (
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newAESBackend(store SecretStore) *Backend {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	return New(store, EngineCapabilities(testEngineInfo()), logrus.NewEntry(logger))
}

func TestSoftkeysSymmetricSuite(t *testing.T) {
	for _, bt := range cryptoengines.SharedSymmetricBackendTests(kmip.ModeCBC, kmip.ModeECB) {
		t.Run(bt.Name, func(t *testing.T) { bt.Fn(t, newAESBackend(newMemStore())) })
	}
}

func TestEngineCapabilitiesAddAES(t *testing.T) {
	caps := EngineCapabilities(testEngineInfo())
	assert.True(t, caps.Supports(kmip.OpCreateKeyPair, kmip.RSA, 2048), "signing capabilities kept")
	for _, l := range []int{128, 192, 256} {
		assert.True(t, caps.Supports(kmip.OpCreate, kmip.AES, l))
	}
}

func generateAES(t *testing.T, b *Backend, id string, length int) cryptoengines.KeyRef {
	t.Helper()
	h, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: length})
	require.NoError(t, err)
	defer cryptoengines.Close(h)
	return h.Ref()
}

// The key is stored as the typed record of C4 D5, under the object id.
func TestAESStoredAsRecord(t *testing.T) {
	store := newMemStore()
	b := newAESBackend(store)
	ref := generateAES(t, b, "aes-1", 256)
	assert.Equal(t, "ref-aes-1", ref.EngineKeyID)

	var rec map[string]any
	require.NoError(t, json.Unmarshal(store.secrets["aes-1"], &rec))
	assert.EqualValues(t, 1, rec["version"])
	assert.Equal(t, "SymmetricKey", rec["object_type"])
	assert.Equal(t, "AES", rec["algorithm"])
	assert.EqualValues(t, 256, rec["length"])
	assert.Len(t, rec["key"], 44, "base64 of 32 bytes")
}

func TestGenerateAESNeedsTheCapability(t *testing.T) {
	b := newTestBackend(newMemStore()) // signing capabilities only
	_, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "x", ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 128})
	assert.ErrorIs(t, err, ErrUnsupported)
	_, err = newAESBackend(newMemStore()).Generate(context.Background(), cryptoengines.GenerateSpec{ID: "x", ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 64})
	assert.ErrorIs(t, err, ErrUnsupported)
}

// A reference never loads another kind of key, nor a record that does not describe the key it names.
func TestAESRecordRefusesMismatch(t *testing.T) {
	store := newMemStore()
	b := newAESBackend(store)
	ctx := context.Background()
	ref := generateAES(t, b, "aes-1", 128)

	wrongLength := ref
	wrongLength.Length = 256
	_, err := b.Load(ctx, wrongLength)
	assert.Error(t, err)

	asPrivate := ref
	asPrivate.ObjectType, asPrivate.Algorithm, asPrivate.Length = kmip.PrivateKey, kmip.ECDSA, 256
	_, err = b.Load(ctx, asPrivate)
	assert.Error(t, err, "a record never loads as a private key")

	for name, record := range map[string]string{
		"v2":    `{"version":2,"object_type":"SymmetricKey","algorithm":"AES","length":128,"key":"AAAAAAAAAAAAAAAAAAAAAA=="}`,
		"extra": `{"version":1,"object_type":"SymmetricKey","algorithm":"AES","length":128,"key":"AAAAAAAAAAAAAAAAAAAAAA==","x":1}`,
		"short": `{"version":1,"object_type":"SymmetricKey","algorithm":"AES","length":128,"key":"AAAA"}`,
	} {
		store.secrets[name] = []byte(record)
		_, err := b.Load(ctx, cryptoengines.KeyRef{ID: name, EngineKeyID: name, ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 128})
		assert.Error(t, err, name)
	}

	signer := generateSigner(t, b)
	asAES := signer
	asAES.ObjectType, asAES.Algorithm, asAES.Length = kmip.SymmetricKey, kmip.AES, 128
	_, err = b.Load(ctx, asAES)
	assert.Error(t, err, "a PEM never loads as a symmetric key")
}

func generateSigner(t *testing.T, b *Backend) cryptoengines.KeyRef {
	t.Helper()
	h, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "rsa-1", ObjectType: kmip.PrivateKey, Algorithm: kmip.RSA, Length: 2048})
	require.NoError(t, err)
	return h.Ref()
}

func TestAESHandleCloseZeroes(t *testing.T) {
	b := newAESBackend(newMemStore())
	h, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "aes-1", ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 128})
	require.NoError(t, err)
	aes, ok := h.(*aesHandle)
	require.True(t, ok)
	key := aes.key
	cryptoengines.Close(h)
	assert.Equal(t, make([]byte, 16), key)
}

// A PKCS5 padding that does not check is reported like a GCM tag failure: no padding oracle.
func TestCBCPaddingErrorIsAuthentication(t *testing.T) {
	b := newAESBackend(newMemStore())
	h, err := b.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "aes-1", ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 128})
	require.NoError(t, err)
	c := h.(cryptoengines.SymmetricCipher)
	p := cryptopolicy.Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingPKCS5}
	out, err := c.Encrypt(context.Background(), p, []byte("hello"), nil)
	require.NoError(t, err)
	out.Ciphertext[len(out.Ciphertext)-1] ^= 0xff
	_, err = c.Decrypt(context.Background(), p, out, nil)
	assert.ErrorIs(t, err, cryptoengines.ErrAuthentication)
	_, err = c.Decrypt(context.Background(), p, cryptoengines.CipherOut{Ciphertext: make([]byte, 15), IV: out.IV}, nil)
	assert.Error(t, err)
}

// A known-answer check of ECB against FIPS-197 C.1 (AES-128), so the block-by-block ECB is the real one.
func TestECBKnownAnswer(t *testing.T) {
	key := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	plain := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	want := []byte{0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a}
	h := &aesHandle{key: key}
	out, err := h.Encrypt(context.Background(), cryptopolicy.Params{Mode: kmip.ModeECB, Padding: kmip.PaddingNone}, append(append([]byte{}, plain...), plain...), nil)
	require.NoError(t, err)
	assert.Equal(t, append(append([]byte{}, want...), want...), out.Ciphertext)
}
