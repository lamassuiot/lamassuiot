package kmip

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The values are KMIP's (Specification §11), identical in 2.1 and 3.0: a TTLV or JSON encoder relies on them.
func TestEnumValues(t *testing.T) {
	assert.EqualValues(t, 0x02, SymmetricKey)
	assert.EqualValues(t, 0x03, PublicKey)
	assert.EqualValues(t, 0x04, PrivateKey)

	assert.EqualValues(t, 0x03, AES)
	assert.EqualValues(t, 0x04, RSA)
	assert.EqualValues(t, 0x06, ECDSA)

	assert.EqualValues(t, 0x01, OpCreate)
	assert.EqualValues(t, 0x02, OpCreateKeyPair)
	assert.EqualValues(t, 0x03, OpRegister)
	assert.EqualValues(t, 0x14, OpDestroy)
	assert.EqualValues(t, 0x21, OpSign)
	assert.EqualValues(t, 0x22, OpSignatureVerify)
}

func TestEnumNamesRoundTrip(t *testing.T) {
	objectTypes := map[ObjectType]string{SymmetricKey: "SymmetricKey", PublicKey: "PublicKey", PrivateKey: "PrivateKey"}
	for v, name := range objectTypes {
		assert.Equal(t, name, v.String())
		parsed, err := ParseObjectType(name)
		require.NoError(t, err)
		assert.Equal(t, v, parsed)
	}

	algorithms := map[CryptographicAlgorithm]string{AES: "AES", RSA: "RSA", ECDSA: "ECDSA"}
	for v, name := range algorithms {
		assert.Equal(t, name, v.String())
		parsed, err := ParseCryptographicAlgorithm(name)
		require.NoError(t, err)
		assert.Equal(t, v, parsed)
	}

	operations := map[Operation]string{
		OpCreate: "Create", OpCreateKeyPair: "CreateKeyPair", OpRegister: "Register",
		OpDestroy: "Destroy", OpSign: "Sign", OpSignatureVerify: "SignatureVerify",
	}
	for v, name := range operations {
		assert.Equal(t, name, v.String())
		parsed, err := ParseOperation(name)
		require.NoError(t, err)
		assert.Equal(t, v, parsed)
	}
}

func TestEnumUnknownValues(t *testing.T) {
	_, err := ParseObjectType("Nope")
	assert.Error(t, err)
	_, err = ParseCryptographicAlgorithm("Nope")
	assert.Error(t, err)
	_, err = ParseOperation("Nope")
	assert.Error(t, err)

	assert.Equal(t, "0x000000ff", ObjectType(0xff).String())
	assert.Equal(t, "0x000000ff", CryptographicAlgorithm(0xff).String())
	assert.Equal(t, "0x000000ff", Operation(0xff).String())
}

func TestLifecycleEnumNamesRoundTrip(t *testing.T) {
	states := map[State]string{StatePreActive: "PreActive", StateActive: "Active", StateDeactivated: "Deactivated",
		StateCompromised: "Compromised", StateDestroyed: "Destroyed", StateDestroyedCompromised: "DestroyedCompromised"}
	for v, name := range states {
		assert.Equal(t, name, v.String())
		parsed, err := ParseState(name)
		require.NoError(t, err)
		assert.Equal(t, v, parsed)
	}
	_, err := ParseState("Pre-Active")
	assert.Error(t, err)

	reasons := map[RevocationReasonCode]string{RevocationUnspecified: "Unspecified", RevocationKeyCompromise: "KeyCompromise",
		RevocationCACompromise: "CACompromise", RevocationAffiliationChanged: "AffiliationChanged",
		RevocationSuperseded: "Superseded", RevocationCessationOfOperation: "CessationOfOperation",
		RevocationPrivilegeWithdrawn: "PrivilegeWithdrawn"}
	for v, name := range reasons {
		assert.Equal(t, name, v.String())
		parsed, err := ParseRevocationReasonCode(name)
		require.NoError(t, err)
		assert.Equal(t, v, parsed)
	}

	operations := map[Operation]string{OpCheck: "Check", OpGetAttributes: "GetAttributes",
		OpGetAttributeList: "GetAttributeList", OpActivate: "Activate", OpRevoke: "Revoke"}
	for v, name := range operations {
		assert.Equal(t, name, v.String())
	}
}

func TestIsCompromise(t *testing.T) {
	assert.True(t, RevocationKeyCompromise.IsCompromise())
	assert.True(t, RevocationCACompromise.IsCompromise())
	for _, c := range []RevocationReasonCode{RevocationUnspecified, RevocationAffiliationChanged, RevocationSuperseded,
		RevocationCessationOfOperation, RevocationPrivilegeWithdrawn} {
		assert.False(t, c.IsCompromise(), c.String())
	}
}

func TestStateText(t *testing.T) {
	b, err := json.Marshal(StatePreActive)
	require.NoError(t, err)
	assert.JSONEq(t, `"PreActive"`, string(b))
	var s State
	require.NoError(t, json.Unmarshal([]byte(`"DestroyedCompromised"`), &s))
	assert.Equal(t, StateDestroyedCompromised, s)
	assert.Error(t, json.Unmarshal([]byte(`"Nope"`), &s))

	b, err = json.Marshal(RevocationCessationOfOperation)
	require.NoError(t, err)
	assert.JSONEq(t, `"CessationOfOperation"`, string(b))
}

func TestUsageMask(t *testing.T) {
	m := UsageSign | UsageCertificateSign | UsageCRLSign
	assert.EqualValues(t, 12289, m)
	assert.True(t, m.Has(UsageCRLSign))
	assert.True(t, m.Has(UsageSign|UsageCRLSign))
	assert.False(t, m.Has(UsageVerify))
	assert.False(t, m.Has(UsageCRLSign|UsageVerify))
	assert.Equal(t, []string{"Sign", "CertificateSign", "CRLSign"}, m.Names())

	parsed, err := ParseUsageMask([]string{"CRLSign", "Sign"})
	require.NoError(t, err)
	assert.Equal(t, UsageSign|UsageCRLSign, parsed)
	_, err = ParseUsageMask([]string{"Nope"})
	assert.Error(t, err)
}

func TestUsageMaskJSON(t *testing.T) {
	b, err := json.Marshal(UsageMask(12289))
	require.NoError(t, err)
	assert.JSONEq(t, `["Sign","CertificateSign","CRLSign"]`, string(b))

	var m UsageMask
	require.NoError(t, json.Unmarshal([]byte(`["Verify"]`), &m))
	assert.Equal(t, UsageVerify, m)
	assert.Error(t, json.Unmarshal([]byte(`["Nope"]`), &m))

	b, err = json.Marshal(UsageMask(0))
	require.NoError(t, err)
	assert.JSONEq(t, `[]`, string(b))
}
