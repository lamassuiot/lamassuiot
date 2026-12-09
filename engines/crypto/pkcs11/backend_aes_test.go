//go:build !windows

package pkcs11

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPKCS11AES(t *testing.T) {
	beforeEach, err := setup(t)
	require.NoError(t, err)

	tests := []struct {
		name string
		fn   func(t *testing.T, e *pkcs11EngineContext)
	}{
		{"AESAttributes", testPKCS11AESAttributes},
		{"AESRefusesTakenID", testPKCS11AESRefusesTakenID},
		{"AESNoECB", testPKCS11AESNoECB},
	}
	for _, bt := range cryptoengines.SharedSymmetricBackendTests() { // GCM only: no ECB or CBC in the token (C4 D2)
		tests = append(tests, struct {
			name string
			fn   func(t *testing.T, e *pkcs11EngineContext)
		}{"Shared/" + bt.Name, func(t *testing.T, e *pkcs11EngineContext) { bt.Fn(t, e) }})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine, err := beforeEach()
			require.NoError(t, err)
			e, ok := engine.(*pkcs11EngineContext)
			require.True(t, ok)
			tt.fn(t, e)
		})
	}
}

// The key is generated sensitive and non-extractable, named after the object id (C4 D6, N1 D9).
func testPKCS11AESAttributes(t *testing.T, e *pkcs11EngineContext) {
	id := "0193f2a0-7c1e-7d4a-9b1e-0000000000a1"
	h, err := e.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 256})
	require.NoError(t, err)
	assert.Equal(t, id, h.Ref().EngineKeyID)

	session, err := e.openLoggedInSession()
	require.NoError(t, err)
	defer e.lowApi.CloseSession(session)
	handles, err := findAllObjects(*e.lowApi, session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, []byte(id)),
	})
	require.NoError(t, err)
	require.Len(t, handles, 1)
	attrs, err := e.lowApi.GetAttributeValue(session, handles[0], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, nil),
	})
	require.NoError(t, err)
	assert.Equal(t, []byte{1}, attrs[0].Value, "CKA_SENSITIVE")
	assert.Equal(t, []byte{0}, attrs[1].Value, "CKA_EXTRACTABLE")
	assert.Equal(t, []byte(id), attrs[2].Value, "CKA_ID")
}

func testPKCS11AESRefusesTakenID(t *testing.T, e *pkcs11EngineContext) {
	id := "0193f2a0-7c1e-7d4a-9b1e-0000000000a2"
	spec := cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 128}
	_, err := e.Generate(context.Background(), spec)
	require.NoError(t, err)
	_, err = e.Generate(context.Background(), spec)
	assert.Error(t, err)
	_, err = e.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	assert.Error(t, err, "a key pair cannot take the id of a secret key")
}

// The token offers GCM only, whatever the KMS policy allows.
func testPKCS11AESNoECB(t *testing.T, e *pkcs11EngineContext) {
	h, err := e.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "0193f2a0-7c1e-7d4a-9b1e-0000000000a3", ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 128})
	require.NoError(t, err)
	_, err = h.(cryptoengines.SymmetricCipher).Encrypt(context.Background(), cryptopolicy.Params{Mode: kmip.ModeECB, Padding: kmip.PaddingNone}, make([]byte, 16), nil)
	assert.ErrorIs(t, err, cryptoengines.ErrModeNotSupported)
}

// symmetricLengths reads the token's mechanisms: without AES key generation or GCM, no AES.
func TestSymmetricLengthsFromMechanismInfo(t *testing.T) {
	gen := pkcs11.MechanismInfo{MinKeySize: 16, MaxKeySize: 32}
	assert.Equal(t, []int{128, 192, 256}, aesLengthsFrom(gen, true, true))
	assert.Equal(t, []int{256}, aesLengthsFrom(pkcs11.MechanismInfo{MinKeySize: 32, MaxKeySize: 32}, true, true))
	assert.Empty(t, aesLengthsFrom(gen, false, true), "no CKM_AES_KEY_GEN")
	assert.Empty(t, aesLengthsFrom(gen, true, false), "no CKM_AES_GCM")
}
