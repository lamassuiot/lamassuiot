package ttlv_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv/kmipxml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type revocationReason struct {
	Code    kmip.RevocationReasonCode `ttlv:"RevocationReasonCode"`
	Message string                    `ttlv:"RevocationMessage,omitempty"`
}

type revokeRequest struct {
	UniqueIdentifier         *string          `ttlv:"UniqueIdentifier"`
	Reason                   revocationReason `ttlv:"RevocationReason"`
	CompromiseOccurrenceDate *time.Time       `ttlv:"CompromiseOccurrenceDate"`
}

type getAttributesRequest struct {
	UniqueIdentifier *string  `ttlv:"UniqueIdentifier"`
	References       []uint32 `ttlv:"AttributeReference"`
}

type checkRequest struct {
	UniqueIdentifier *string        `ttlv:"UniqueIdentifier"`
	UsageLimitsCount *int64         `ttlv:"UsageLimitsCount"`
	Mask             kmip.UsageMask `ttlv:"CryptographicUsageMask,omitempty"`
}

func leaf(name string, typ ttlv.Type, v any) *ttlv.Node {
	tag, ok := ttlv.TagByName(name)
	if !ok {
		panic(name)
	}
	return &ttlv.Node{Tag: tag, Type: typ, Value: v}
}

func structure(name string, children ...*ttlv.Node) *ttlv.Node {
	n := leaf(name, ttlv.TypeStructure, nil)
	n.Children = children
	return n
}

func TestUnmarshalRevokeRequest(t *testing.T) {
	when := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	payload := structure("RequestPayload",
		leaf("UniqueIdentifier", ttlv.TypeTextString, "id-1"),
		structure("RevocationReason",
			leaf("RevocationReasonCode", ttlv.TypeEnumeration, uint32(kmip.RevocationKeyCompromise)),
			leaf("RevocationMessage", ttlv.TypeTextString, "leak")),
		leaf("CompromiseOccurrenceDate", ttlv.TypeDateTime, when))

	var req revokeRequest
	require.NoError(t, ttlv.Unmarshal(payload, &req))
	require.NotNil(t, req.UniqueIdentifier)
	assert.Equal(t, "id-1", *req.UniqueIdentifier)
	assert.Equal(t, revocationReason{Code: kmip.RevocationKeyCompromise, Message: "leak"}, req.Reason)
	assert.Equal(t, when, *req.CompromiseOccurrenceDate)

	var noID revokeRequest
	require.NoError(t, ttlv.Unmarshal(structure("RequestPayload", payload.Children[1]), &noID))
	assert.Nil(t, noID.UniqueIdentifier, "optional fields stay nil")
	assert.Nil(t, noID.CompromiseOccurrenceDate)
}

func TestUnmarshalMissingRequiredField(t *testing.T) {
	var req revokeRequest
	err := ttlv.Unmarshal(structure("RequestPayload", leaf("UniqueIdentifier", ttlv.TypeTextString, "id-1")), &req)
	assert.ErrorIs(t, err, ttlv.ErrMissingField)
	assert.ErrorContains(t, err, "RevocationReason")
}

func TestUnmarshalRepeated(t *testing.T) {
	state, _ := ttlv.TagByName("State")
	name, _ := ttlv.TagByName("Name")
	payload := structure("RequestPayload",
		leaf("UniqueIdentifier", ttlv.TypeTextString, "id-1"),
		leaf("AttributeReference", ttlv.TypeEnumeration, uint32(state)),
		leaf("AttributeReference", ttlv.TypeEnumeration, uint32(name)))
	var req getAttributesRequest
	require.NoError(t, ttlv.Unmarshal(payload, &req))
	assert.Equal(t, []uint32{uint32(state), uint32(name)}, req.References)
}

func TestUnmarshalMask(t *testing.T) {
	payload := structure("RequestPayload",
		leaf("CryptographicUsageMask", ttlv.TypeInteger, uint32(kmip.UsageSign|kmip.UsageCRLSign)),
		leaf("UsageLimitsCount", ttlv.TypeLongInteger, int64(3)))
	var req checkRequest
	require.NoError(t, ttlv.Unmarshal(payload, &req))
	assert.Equal(t, kmip.UsageSign|kmip.UsageCRLSign, req.Mask)
	assert.EqualValues(t, 3, *req.UsageLimitsCount)
}

func TestUnmarshalTypeMismatch(t *testing.T) {
	var req revokeRequest
	err := ttlv.Unmarshal(structure("RequestPayload",
		leaf("UniqueIdentifier", ttlv.TypeInteger, int32(1)),
		structure("RevocationReason", leaf("RevocationReasonCode", ttlv.TypeEnumeration, uint32(1)))), &req)
	assert.ErrorContains(t, err, "UniqueIdentifier")

	err = ttlv.Unmarshal(structure("RequestPayload",
		structure("RevocationReason", leaf("RevocationReasonCode", ttlv.TypeEnumeration, uint32(0x99)))), &req)
	assert.ErrorContains(t, err, "RevocationReasonCode", "an enumeration value the Specification does not name")
}

func TestUnmarshalNeedsAStructPointer(t *testing.T) {
	var req revokeRequest
	assert.Error(t, ttlv.Unmarshal(structure("RequestPayload"), req))
	assert.Error(t, ttlv.Unmarshal(leaf("UniqueIdentifier", ttlv.TypeTextString, "x"), &req))
	assert.Error(t, ttlv.Unmarshal(nil, &req))
}

type response struct {
	UniqueIdentifier string         `ttlv:"UniqueIdentifier"`
	Mask             kmip.UsageMask `ttlv:"CryptographicUsageMask,omitempty"`
	Count            *int64         `ttlv:"UsageLimitsCount"`
	Attributes       *ttlv.Node     `ttlv:"Attributes"`
	Extra            []*ttlv.Node   `ttlv:"AttributeReference"`
}

func TestMarshalOmitsNilAndOrder(t *testing.T) {
	n, err := ttlv.Marshal(mustTag("ResponsePayload"), response{UniqueIdentifier: "id-1"})
	require.NoError(t, err)
	assert.True(t, ttlv.Equal(structure("ResponsePayload", leaf("UniqueIdentifier", ttlv.TypeTextString, "id-1")), n))

	three := int64(3)
	n, err = ttlv.Marshal(mustTag("ResponsePayload"), &response{UniqueIdentifier: "id-1", Mask: kmip.UsageSign, Count: &three})
	require.NoError(t, err)
	assert.True(t, ttlv.Equal(structure("ResponsePayload",
		leaf("UniqueIdentifier", ttlv.TypeTextString, "id-1"),
		leaf("CryptographicUsageMask", ttlv.TypeInteger, uint32(kmip.UsageSign)),
		leaf("UsageLimitsCount", ttlv.TypeLongInteger, int64(3))), n), kmipxml.Marshal(n))
}

func TestMarshalRawChildren(t *testing.T) {
	attrs := structure("Attributes", leaf("State", ttlv.TypeEnumeration, uint32(kmip.StateActive)))
	refs := []*ttlv.Node{leaf("AttributeReference", ttlv.TypeEnumeration, uint32(mustTag("State")))}
	n, err := ttlv.Marshal(mustTag("ResponsePayload"), response{UniqueIdentifier: "id-1", Attributes: attrs, Extra: refs})
	require.NoError(t, err)
	assert.True(t, ttlv.Equal(structure("ResponsePayload", leaf("UniqueIdentifier", ttlv.TypeTextString, "id-1"), attrs, refs[0]), n))
}

func TestMarshalRejectsUnknownEnumeration(t *testing.T) {
	_, err := ttlv.Marshal(mustTag("RequestPayload"), revokeRequest{Reason: revocationReason{Code: 0x99}})
	assert.ErrorContains(t, err, "RevocationReasonCode")
}

// A GetAttributes request of the OASIS corpus decodes into a typed request and encodes back to the same tree.
func TestRoundTripCorpusRequest(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "backend", "pkg", "kmip", "conformance", "testdata", "oasis", "kmip-v2.1",
		"profiles", "mandatory", "AKLC-M-1-21.xml")
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	msgs, err := kmipxml.Decode(f, kmipxml.Options{AllowSymbols: true})
	require.NoError(t, err)

	var payload *ttlv.Node
	for _, m := range msgs {
		bi := m.Child(mustTag("BatchItem"))
		if op := bi.Child(mustTag("Operation")); m.Tag == mustTag("RequestMessage") && op.Value == uint32(kmip.OpGetAttributes) {
			payload = bi.Child(mustTag("RequestPayload"))
			break
		}
	}
	require.NotNil(t, payload)
	// The corpus binds the identifier symbolically; give it a value as the runner does.
	payload.Children[0].Symbol, payload.Children[0].Value = "", "id-0"

	var req getAttributesRequest
	require.NoError(t, ttlv.Unmarshal(payload, &req))
	assert.Len(t, req.References, 13)
	back, err := ttlv.Marshal(payload.Tag, req)
	require.NoError(t, err)
	assert.True(t, ttlv.Equal(payload, back), kmipxml.Marshal(back))
}

func mustTag(name string) ttlv.Tag {
	t, ok := ttlv.TagByName(name)
	if !ok {
		panic(name)
	}
	return t
}
