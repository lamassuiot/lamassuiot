package models

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AES is a key type of the engines (C4 D11): outside the x509 range, named AES in JSON.
func TestKeyTypeAES(t *testing.T) {
	kt, err := ParseKeyType("AES")
	require.NoError(t, err)
	assert.Equal(t, KeyTypeAES, *kt)
	assert.Equal(t, "AES", KeyTypeAES.String())

	out, err := json.Marshal(SupportedKeyTypeInfo{Type: KeyTypeAES, Sizes: []int{128}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"type":"AES","sizes":[128]}`, string(out))
	var back SupportedKeyTypeInfo
	require.NoError(t, json.Unmarshal(out, &back))
	assert.Equal(t, KeyTypeAES, back.Type)
}

// A symmetric key has no public key: its JSON leaves out public_key_id, digest and public_key (C4).
func TestSymmetricKeyJSONOmitsPublicFields(t *testing.T) {
	out, err := json.Marshal(Key{ID: "k", ObjectType: "SymmetricKey", Algorithm: "AES", Size: 256})
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(out, &m))
	for _, f := range []string{"public_key_id", "digest", "public_key"} {
		assert.NotContains(t, m, f)
	}
	out, err = json.Marshal(Key{ID: "k", PublicKeyID: "p", Digest: "d", PublicKey: "pk"})
	require.NoError(t, err)
	assert.Contains(t, string(out), `"public_key_id":"p"`)
}

// RFC 7512 names a symmetric key's type secret-key.
func TestPKCS11URIOfASymmetricKey(t *testing.T) {
	k := Key{ID: "k", EngineID: "e1", ObjectType: "SymmetricKey"}
	k.SetPKCS11URI()
	assert.Equal(t, "pkcs11:token-id=e1;id=k;type=secret-key", k.PKCS11URI)
	pair := Key{ID: "p", EngineID: "e1", HasPrivateKey: true, ObjectType: "PrivateKey"}
	pair.SetPKCS11URI()
	assert.Equal(t, "pkcs11:token-id=e1;id=p;type=private", pair.PKCS11URI)
}
