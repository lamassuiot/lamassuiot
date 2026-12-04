package kmip

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttributeJSON(t *testing.T) {
	when := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	attrs := []Attribute{
		{Name: "State", Value: StateActive},
		{Name: "CryptographicUsageMask", Value: UsageSign | UsageCRLSign},
		{Name: "ActivationDate", Value: when},
		{Name: "Name", Value: Name{Value: "root-ca", Type: NameTypeUninterpretedTextString}},
		{Name: "Link", Index: 0, Value: Link{Type: LinkPublicKey, LinkedObjectID: "id-2"}},
		{Name: "RevocationReason", Value: RevocationReason{Code: RevocationKeyCompromise, Message: "leak"}},
		{Name: "UsageLimits", Value: UsageLimits{Total: 10, Count: 9, Unit: UnitObject}},
	}
	b, err := json.Marshal(attrs)
	require.NoError(t, err)
	assert.JSONEq(t, `[
		{"name":"State","index":0,"value":"Active"},
		{"name":"CryptographicUsageMask","index":0,"value":["Sign","CRLSign"]},
		{"name":"ActivationDate","index":0,"value":"2026-12-02T10:00:00Z"},
		{"name":"Name","index":0,"value":{"value":"root-ca","type":"UninterpretedTextString"}},
		{"name":"Link","index":0,"value":{"link_type":"PublicKeyLink","linked_object_id":"id-2"}},
		{"name":"RevocationReason","index":0,"value":{"code":"KeyCompromise","message":"leak"}},
		{"name":"UsageLimits","index":0,"value":{"total":10,"count":9,"unit":"Object"}}
	]`, string(b))
}

func TestRevocationReasonAndUsageLimitsRoundTrip(t *testing.T) {
	var r RevocationReason
	require.NoError(t, json.Unmarshal([]byte(`{"code":"CessationOfOperation","message":"m"}`), &r))
	assert.Equal(t, RevocationReason{Code: RevocationCessationOfOperation, Message: "m"}, r)

	var u UsageLimits
	require.NoError(t, json.Unmarshal([]byte(`{"total":5,"count":2,"unit":"Byte"}`), &u))
	assert.Equal(t, UsageLimits{Total: 5, Count: 2, Unit: UnitByte}, u)
}

// Final review, Important 2: every enumeration value of an attribute is written by its KMIP name in JSON, as the REST
// contract says, the object type and algorithm included.
func TestAttributeJSONNamesEveryEnumeration(t *testing.T) {
	b, err := json.Marshal([]Attribute{{Name: "ObjectType", Value: PrivateKey}, {Name: "CryptographicAlgorithm", Value: RSA},
		{Name: "CryptographicLength", Value: int32(2048)}})
	require.NoError(t, err)
	assert.JSONEq(t, `[{"name":"ObjectType","index":0,"value":"PrivateKey"},
		{"name":"CryptographicAlgorithm","index":0,"value":"RSA"},
		{"name":"CryptographicLength","index":0,"value":2048}]`, string(b))
}
