package ttlv

import (
	"math/big"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Counts after the generator's overrides (CT design, "Spec and corpus errata").
func TestTableCounts(t *testing.T) {
	assert.Len(t, tagNames, 354)

	values := 0
	for _, table := range enumerations {
		values += len(table)
	}
	assert.Equal(t, 648, values)

	assert.Len(t, masks[TagCryptographicUsageMask], 16)
	assert.Len(t, masks[TagProtectionStorageMask], 14)
	assert.Len(t, masks[TagStorageStatusMask], 3)
}

// The typed enumerations of core/pkg/kmip agree with the generated tables.
func TestTablesAgainstTypedEnums(t *testing.T) {
	check := func(tag Tag, v uint32, s string) {
		t.Helper()
		name, ok := EnumName(tag, v)
		assert.True(t, ok, "%s 0x%08x not in the tables", tag, v)
		assert.Equal(t, s, name)
	}
	for _, v := range []kmip.ObjectType{kmip.SymmetricKey, kmip.PublicKey, kmip.PrivateKey} {
		check(TagObjectType, uint32(v), v.String())
	}
	for _, v := range []kmip.CryptographicAlgorithm{kmip.AES, kmip.RSA, kmip.ECDSA} {
		check(TagCryptographicAlgorithm, uint32(v), v.String())
	}
	for _, v := range []kmip.Operation{kmip.OpCreate, kmip.OpCreateKeyPair, kmip.OpRegister, kmip.OpDestroy, kmip.OpSign, kmip.OpSignatureVerify} {
		check(TagOperation, uint32(v), v.String())
	}
	for _, v := range []kmip.ResultStatus{kmip.StatusSuccess, kmip.StatusOperationFailed, kmip.StatusOperationPending, kmip.StatusOperationUndone} {
		check(TagResultStatus, uint32(v), v.String())
	}
	for _, v := range []kmip.ResultReason{kmip.ReasonInvalidMessage, kmip.ReasonOperationNotSupported, kmip.ReasonPermissionDenied,
		kmip.ReasonUnsupportedProtocolVersion, kmip.ReasonGeneralFailure} {
		check(TagResultReason, uint32(v), v.String())
	}
}

func TestTagString(t *testing.T) {
	assert.EqualValues(t, 0x420001, TagActivationDate)
	assert.Equal(t, "ActivationDate", TagActivationDate.String())
	assert.Equal(t, "0x54ffff", Tag(0x54ffff).String())

	tag, ok := TagByName("ActivationDate")
	assert.True(t, ok)
	assert.Equal(t, TagActivationDate, tag)
	_, ok = TagByName("Nope")
	assert.False(t, ok)
}

func TestTypeNames(t *testing.T) {
	assert.EqualValues(t, 0x01, TypeStructure)
	assert.EqualValues(t, 0x0B, TypeDateTimeExtended)
	for typ := TypeStructure; typ <= TypeDateTimeExtended; typ++ {
		back, ok := TypeByName(typ.String())
		assert.True(t, ok, "type 0x%02x", uint8(typ))
		assert.Equal(t, typ, back)
	}
	assert.Equal(t, "DateTimeExtended", TypeDateTimeExtended.String())
	_, ok := TypeByName("Nope")
	assert.False(t, ok)
}

func TestEnumerations(t *testing.T) {
	v, ok := EnumByName(TagObjectType, "SymmetricKey")
	assert.True(t, ok)
	assert.EqualValues(t, 2, v)

	// Overrides: AttributeReference uses the tag table, MaskGeneratorHashingAlgorithm the hashing one.
	v, ok = EnumByName(TagAttributeReference, "ActivationDate")
	assert.True(t, ok)
	assert.EqualValues(t, 0x420001, v)
	h, ok := EnumByName(TagHashingAlgorithm, "SHA_256")
	require.True(t, ok)
	v, ok = EnumByName(TagMaskGeneratorHashingAlgorithm, "SHA_256")
	assert.True(t, ok)
	assert.Equal(t, h, v)

	// Spec errata fixed by the generator.
	v, ok = EnumByName(TagMaskGenerator, "MGF1")
	assert.True(t, ok)
	assert.EqualValues(t, 1, v)
	v, ok = EnumByName(TagPKCS_11Function, "C_GetInfo")
	assert.True(t, ok)
	assert.EqualValues(t, 3, v)
	v, ok = EnumByName(TagSplitKeyMethod, "PolynomialSharingGF2_8")
	assert.True(t, ok)
	assert.EqualValues(t, 4, v)

	name, ok := EnumName(TagResultReason, 0x39)
	assert.True(t, ok)
	assert.Equal(t, "NotAuthorised", name)

	_, ok = EnumByName(TagObjectType, "Nope")
	assert.False(t, ok)
	_, ok = EnumByName(TagActivationDate, "SymmetricKey") // not an enumeration tag
	assert.False(t, ok)
	_, ok = EnumName(TagObjectType, 0x7fffffff)
	assert.False(t, ok)
}

func TestMasks(t *testing.T) {
	v, ok := MaskByNames(TagCryptographicUsageMask, []string{"Encrypt", "Decrypt", "CertificateSign"})
	assert.True(t, ok)
	assert.EqualValues(t, 0x100c, v)

	names, rest := MaskNames(TagCryptographicUsageMask, 0x100c|0x40)
	assert.Equal(t, []string{"Encrypt", "Decrypt", "CertificateSign"}, names)
	assert.EqualValues(t, 0x40, rest)

	_, ok = MaskByNames(TagCryptographicUsageMask, []string{"Encrypt", "Nope"})
	assert.False(t, ok)
	assert.True(t, IsMask(TagCryptographicUsageMask))
	assert.False(t, IsMask(TagObjectType))
}

func TestEqual(t *testing.T) {
	at := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	tree := func(when time.Time, swap bool) *Node {
		a := &Node{Tag: TagActivationDate, Type: TypeDateTime, Value: when}
		b := &Node{Tag: TagCryptographicLength, Type: TypeInteger, Value: int32(256)}
		children := []*Node{a, b}
		if swap {
			children = []*Node{b, a}
		}
		return &Node{Tag: TagAttributes, Type: TypeStructure, Children: children}
	}

	assert.True(t, Equal(tree(at, false), tree(at, false)))
	assert.True(t, Equal(tree(at, false), tree(at.In(time.FixedZone("+10", 10*3600)), false)), "same instant, other zone")
	assert.False(t, Equal(tree(at, false), tree(at, true)), "child order matters")
	assert.False(t, Equal(tree(at, false), tree(at.Add(time.Second), false)))

	big1 := &Node{Tag: TagActivationDate, Type: TypeBigInteger, Value: big.NewInt(1)}
	assert.True(t, Equal(big1, &Node{Tag: TagActivationDate, Type: TypeBigInteger, Value: big.NewInt(1)}))
	bytes1 := &Node{Tag: TagActivationDate, Type: TypeByteString, Value: []byte{1}}
	assert.False(t, Equal(bytes1, &Node{Tag: TagActivationDate, Type: TypeByteString, Value: []byte{2}}))
	sym := &Node{Tag: TagUniqueIdentifier, Type: TypeTextString, Symbol: "$UNIQUE_IDENTIFIER_0"}
	assert.True(t, Equal(sym, &Node{Tag: TagUniqueIdentifier, Type: TypeTextString, Symbol: "$UNIQUE_IDENTIFIER_0"}))
	assert.False(t, Equal(sym, &Node{Tag: TagUniqueIdentifier, Type: TypeTextString, Value: "x"}))
	assert.False(t, Equal(nil, sym))
	assert.True(t, Equal(nil, nil))

	root := tree(at, false)
	assert.Equal(t, TagActivationDate, root.Child(TagActivationDate).Tag)
	assert.Nil(t, root.Child(TagObjectType))
	assert.Len(t, root.All(TagCryptographicLength), 1)
}
