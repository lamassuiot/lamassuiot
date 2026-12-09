package attrs_test

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/attrs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEveryRuleNameIsATag(t *testing.T) {
	rules := attrs.Supported()
	require.Len(t, rules, 25)
	seen := map[string]bool{}
	for _, r := range rules {
		_, ok := ttlv.TagByName(r.Name)
		assert.True(t, ok, r.Name)
		assert.False(t, seen[r.Name], "duplicate %s", r.Name)
		seen[r.Name] = true
		assert.NotEmpty(t, r.Types, r.Name)
	}
}

func TestStateIsServerSetReadOnly(t *testing.T) {
	for _, name := range []string{"State", "UniqueIdentifier", "ObjectType", "InitialDate", "LastChangeDate", "DestroyDate",
		"CompromiseDate", "AlwaysSensitive", "NeverExtractable"} {
		r, ok := attrs.Lookup(name)
		require.True(t, ok, name)
		assert.Equal(t, attrs.SetByServer, r.SetBy, name)
		assert.False(t, r.ClientModifiable, name)
	}
	r, ok := attrs.Lookup("ActivationDate")
	require.True(t, ok)
	assert.Equal(t, attrs.SetByServerOrClient, r.SetBy)
	assert.True(t, r.ClientModifiable)
}

func TestMultiInstance(t *testing.T) {
	for _, name := range []string{"Name", "AlternativeName", "ObjectGroup", "Link"} {
		r, _ := attrs.Lookup(name)
		assert.True(t, r.Multi, name)
	}
	r, _ := attrs.Lookup("State")
	assert.False(t, r.Multi)
}

// The key's default Cryptographic Parameters (§4.13): set by the client on Create, read-only in C4, one instance.
func TestAttrsCryptographicParameters(t *testing.T) {
	r, ok := attrs.Lookup("CryptographicParameters")
	require.True(t, ok)
	assert.Equal(t, attrs.SetByServerOrClient, r.SetBy)
	assert.False(t, r.ClientModifiable)
	assert.False(t, r.Multi)
}

func TestLookupUnknown(t *testing.T) {
	_, ok := attrs.Lookup("Foo")
	assert.False(t, ok)
	_, ok = attrs.Lookup("Digest")
	assert.False(t, ok, "Digest arrives with the key format codec (C5)")
}

func TestTypes(t *testing.T) {
	r, _ := attrs.Lookup("Link")
	assert.ElementsMatch(t, []kmip.ObjectType{kmip.PublicKey, kmip.PrivateKey}, r.Types)
	r, _ = attrs.Lookup("State")
	assert.ElementsMatch(t, []kmip.ObjectType{kmip.SymmetricKey, kmip.PublicKey, kmip.PrivateKey}, r.Types)
}
