package conformance

import (
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func vectorPairs(t *testing.T, id string) []Pair {
	t.Helper()
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)
	for _, v := range vectors {
		if v.ID == id {
			msgs, err := v.Messages()
			require.NoError(t, err)
			pairs, err := Pairs(msgs)
			require.NoError(t, err)
			return pairs
		}
	}
	t.Fatalf("vector %s not in the corpus", id)
	return nil
}

func TestPairs(t *testing.T) {
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)

	total, interop := 0, 0
	for _, v := range vectors {
		msgs, err := v.Messages()
		require.NoError(t, err)
		pairs, err := Pairs(msgs)
		require.NoError(t, err, v.ID)
		assert.NotEmpty(t, pairs, "%s sends nothing", v.ID)
		total += len(pairs)
		interop += len(msgs)/2 - len(pairs)
		for _, p := range pairs {
			for _, bi := range p.Request.All(ttlv.TagBatchItem) {
				assert.NotEqual(t, "Interop", opName(bi), "%s: Interop item left in a pair", v.ID)
			}
		}
	}
	assert.Equal(t, 1283, total+interop, "2 566 messages are 1 283 pairs")
	assert.Positive(t, interop, "the corpus has Interop-only requests")

	req := func(ops ...kmip.Operation) *ttlv.Node {
		n := &ttlv.Node{Tag: ttlv.TagRequestMessage, Type: ttlv.TypeStructure}
		for _, op := range ops {
			n.Children = append(n.Children, &ttlv.Node{Tag: ttlv.TagBatchItem, Type: ttlv.TypeStructure, Children: []*ttlv.Node{
				{Tag: ttlv.TagOperation, Type: ttlv.TypeEnumeration, Value: uint32(op)}}})
		}
		return n
	}
	resp := &ttlv.Node{Tag: ttlv.TagResponseMessage, Type: ttlv.TypeStructure}
	interopOp, ok := ttlv.EnumByName(ttlv.TagOperation, "Interop")
	require.True(t, ok)

	_, err = Pairs([]*ttlv.Node{req(kmip.Operation(interopOp), kmip.OpCreate), resp})
	assert.Error(t, err, "a request mixing Interop with other operations")
	_, err = Pairs([]*ttlv.Node{req(kmip.OpCreate)})
	assert.Error(t, err, "a request without its response")
	_, err = Pairs([]*ttlv.Node{resp, req(kmip.OpCreate)})
	assert.Error(t, err, "messages out of order")
}

func TestNeeds(t *testing.T) {
	cases := map[string][]string{
		"SKLC-M-1-21":        {"op:Create", "op:GetAttributes", "obj:SymmetricKey", "alg:AES"},
		"CS-BC-M-GCM-1-21":   {"op:Encrypt", "mode:GCM", "policy:gcm-client-iv"},
		"TC-STREAM-ENC-1-21": {"feature:streaming"},
		"TC-DLOGIN-2-21":     {"feature:login"},
		"CS-AC-M-3-21":       {"policy:sha1"},
	}
	for id, want := range cases {
		needs := Needs(vectorPairs(t, id))
		for _, code := range want {
			assert.True(t, needs.Has(code), "%s needs %s; got %v", id, code, needs.Sorted())
		}
		for _, code := range needs.Sorted() {
			assert.False(t, strings.HasPrefix(code, "op:Interop"), "%s", id)
		}
	}

	// GCM with a server-generated IV is not the client-IV policy.
	assert.False(t, Needs(vectorPairs(t, "CS-BC-M-1-21")).Has("policy:gcm-client-iv"))
}

func TestCapabilitiesMissing(t *testing.T) {
	needs := NeedSet{}
	for _, c := range []string{"op:Create", "obj:SymmetricKey", "alg:AES", "mode:GCM", "policy:sha1", "feature:async"} {
		needs.add(c)
	}
	assert.Equal(t, needs.Sorted(), Capabilities{}.Missing(needs))

	gcm, _ := ttlv.EnumByName(ttlv.TagBlockCipherMode, "GCM")
	caps := Capabilities{
		Operations:       []kmip.Operation{kmip.OpCreate},
		ObjectTypes:      []kmip.ObjectType{kmip.SymmetricKey},
		Algorithms:       []kmip.CryptographicAlgorithm{kmip.AES},
		BlockCipherModes: []uint32{gcm},
		Features:         []string{"async"},
	}
	assert.Equal(t, []string{"policy:sha1"}, caps.Missing(needs), "a policy is never covered")
}

// C4 records, from the vectors themselves, why some Create vectors do not pass in C4: a Quantum Safe evaluation (out of
// scope), a vendor attribute (attribute operations, C6) and an expected Extractable key (extractability, C5).
func TestNeedsC4Attributes(t *testing.T) {
	assert.Contains(t, Needs(vectorPairs(t, "QS-M-2-21")).Sorted(), "attr:QuantumSafe")
	assert.Contains(t, Needs(vectorPairs(t, "TC-RNG-ATTR-2-21")).Sorted(), "attr:vendor")
	assert.Contains(t, Needs(vectorPairs(t, "SKLC-O-1-21")).Sorted(), "attr:Extractable")
	assert.Contains(t, Needs(vectorPairs(t, "AKLC-O-1-21")).Sorted(), "attr:Extractable")
	for _, id := range []string{"SKLC-M-1-21", "SKLC-M-2-21", "AKLC-M-1-21", "AKLC-M-2-21", "CS-BC-M-1-21", "SKFF-M-1-21"} {
		for _, code := range Needs(vectorPairs(t, id)).Sorted() {
			assert.NotContains(t, code, "attr:", id)
		}
	}
	assert.True(t, outOfScope("attr:QuantumSafe"))
	assert.Equal(t, "C6", PlannedPhase(NeedSet{"op:Create": {}, "attr:vendor": {}}, nil))
	assert.Equal(t, "C5", PlannedPhase(NeedSet{"op:Create": {}, "attr:Extractable": {}}, nil))
}

// A public key is extractable on any server: only an extractable private or symmetric key asks for C5 (final review,
// minor).
func TestNeedsExtractableIgnoresPublicKeys(t *testing.T) {
	attributes := func(objectType kmip.ObjectType) *ttlv.Node {
		return &ttlv.Node{Tag: ttlv.TagResponseMessage, Type: ttlv.TypeStructure, Children: []*ttlv.Node{
			{Tag: ttlv.TagAttributes, Type: ttlv.TypeStructure, Children: []*ttlv.Node{
				{Tag: ttlv.TagObjectType, Type: ttlv.TypeEnumeration, Value: uint32(objectType)},
				{Tag: ttlv.TagExtractable, Type: ttlv.TypeBoolean, Value: true},
			}},
		}}
	}
	request := &ttlv.Node{Tag: ttlv.TagRequestMessage, Type: ttlv.TypeStructure}
	assert.NotContains(t, Needs([]Pair{{Request: request, Response: attributes(kmip.PublicKey)}}).Sorted(), "attr:Extractable")
	assert.Contains(t, Needs([]Pair{{Request: request, Response: attributes(kmip.PrivateKey)}}).Sorted(), "attr:Extractable")
	assert.Contains(t, Needs([]Pair{{Request: request, Response: attributes(kmip.SymmetricKey)}}).Sorted(), "attr:Extractable")
}
