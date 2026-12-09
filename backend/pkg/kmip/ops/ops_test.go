package ops_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/ops"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv/kmipxml"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const objectID = "8c4d2b7a-1e3f-4a5b-8c6d-9e0f1a2b3c4d"

func tag(name string) ttlv.Tag {
	t, ok := ttlv.TagByName(name)
	if !ok {
		panic(name)
	}
	return t
}

func leaf(name string, typ ttlv.Type, v any) *ttlv.Node {
	return &ttlv.Node{Tag: tag(name), Type: typ, Value: v}
}

func structure(name string, children ...*ttlv.Node) *ttlv.Node {
	return &ttlv.Node{Tag: tag(name), Type: ttlv.TypeStructure, Children: children}
}

func uid() *ttlv.Node { return leaf("UniqueIdentifier", ttlv.TypeTextString, objectID) }

// send runs one batch item through a dispatcher with the C3 handlers over svc.
func send(svc services.KMSService, op kmip.Operation, payload ...*ttlv.Node) *ttlv.Node {
	d := dispatch.New(dispatch.WithAuthorizer(dispatch.AllowAll))
	ops.Register(d, svc)
	req := structure("RequestMessage",
		structure("RequestHeader",
			structure("ProtocolVersion", leaf("ProtocolVersionMajor", ttlv.TypeInteger, int32(2)), leaf("ProtocolVersionMinor", ttlv.TypeInteger, int32(1))),
			leaf("BatchCount", ttlv.TypeInteger, int32(1))),
		structure("BatchItem", leaf("Operation", ttlv.TypeEnumeration, uint32(op)), structure("RequestPayload", payload...)))
	return d.Handle(context.Background(), req).Child(tag("BatchItem"))
}

func assertSuccess(t *testing.T, item *ttlv.Node) *ttlv.Node {
	t.Helper()
	require.EqualValues(t, kmip.StatusSuccess, item.Child(tag("ResultStatus")).Value, kmipxml.Marshal(item))
	return item.Child(tag("ResponsePayload"))
}

func assertReason(t *testing.T, item *ttlv.Node, reason kmip.ResultReason) {
	t.Helper()
	require.EqualValues(t, kmip.StatusOperationFailed, item.Child(tag("ResultStatus")).Value)
	assert.EqualValues(t, reason, item.Child(tag("ResultReason")).Value, kmipxml.Marshal(item))
}

var byObject = services.KeyActionInput{ObjectID: objectID}

func TestRegisterRegistersTheC3AndC4Operations(t *testing.T) {
	d := dispatch.New()
	ops.Register(d, new(svcmock.MockKMSService))
	assert.Equal(t, []kmip.Operation{kmip.OpCreate, kmip.OpCreateKeyPair, kmip.OpCheck, kmip.OpGetAttributes,
		kmip.OpGetAttributeList, kmip.OpActivate, kmip.OpRevoke, kmip.OpDestroy, kmip.OpEncrypt, kmip.OpDecrypt, kmip.OpSign,
		kmip.OpSignatureVerify}, d.Operations())
}

func TestActivate(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("ActivateKey", mock.Anything, byObject).Return(&models.Key{ID: "row"}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpActivate, uid()))
	assert.True(t, ttlv.Equal(structure("ResponsePayload", uid()), payload), "the object asked for, not the REST row")
}

func TestActivateWrongState(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("ActivateKey", mock.Anything, byObject).Return(nil, fmt.Errorf("%w: Active", errs.ErrKeyWrongState))
	assertReason(t, send(svc, kmip.OpActivate, uid()), kmip.ReasonWrongKeyLifecycleState)
}

func TestRevoke(t *testing.T) {
	when := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	svc := new(svcmock.MockKMSService)
	svc.On("RevokeKey", mock.Anything, services.RevokeKeyInput{KeyActionInput: byObject, Reason: kmip.RevocationKeyCompromise,
		Message: "leak", CompromiseOccurrenceDate: &when}).Return(&models.Key{}, nil)
	assertSuccess(t, send(svc, kmip.OpRevoke, uid(),
		structure("RevocationReason", leaf("RevocationReasonCode", ttlv.TypeEnumeration, uint32(kmip.RevocationKeyCompromise)),
			leaf("RevocationMessage", ttlv.TypeTextString, "leak")),
		leaf("CompromiseOccurrenceDate", ttlv.TypeDateTime, when)))
	svc.AssertExpectations(t)
}

func TestRevokeWithoutReason(t *testing.T) {
	assertReason(t, send(new(svcmock.MockKMSService), kmip.OpRevoke, uid()), kmip.ReasonInvalidField)
}

// Review Focus 5: KMIP names one object; the service gets the public half's id as given.
func TestDestroyPublicKeyObjectID(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("DestroyKey", mock.Anything, byObject).Return(&models.Key{ID: "private"}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpDestroy, uid()))
	assert.Equal(t, objectID, payload.Child(tag("UniqueIdentifier")).Value)
}

func TestDestroyTwice(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("DestroyKey", mock.Anything, byObject).Return(nil, errs.ErrKeyDestroyed)
	assertReason(t, send(svc, kmip.OpDestroy, uid()), kmip.ReasonObjectDestroyed)
}

func TestMissingUniqueIdentifier(t *testing.T) {
	item := send(new(svcmock.MockKMSService), kmip.OpActivate)
	assertReason(t, item, kmip.ReasonInvalidField)
	assert.Contains(t, item.Child(tag("ResultMessage")).Value, "ID Placeholder")
}

func TestCheck(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("CheckKey", mock.Anything, services.CheckKeyInput{KeyActionInput: byObject, UsageMask: kmip.UsageVerify}).
		Return(&services.CheckKeyOutput{ID: objectID}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpCheck, uid(), leaf("CryptographicUsageMask", ttlv.TypeInteger, uint32(kmip.UsageVerify))))
	assert.True(t, ttlv.Equal(structure("ResponsePayload", uid()), payload))
}

func TestCheckDeniedKeepsPayload(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	three := int64(3)
	svc.On("CheckKey", mock.Anything, services.CheckKeyInput{KeyActionInput: byObject, UsageMask: kmip.UsageSign, UsageLimitsCount: &three}).
		Return(&services.CheckKeyOutput{ID: objectID, DeniedUsageMask: kmip.UsageSign}, fmt.Errorf("%w: Sign", errs.ErrKeyUsageNotAllowed))
	item := send(svc, kmip.OpCheck, uid(), leaf("UsageLimitsCount", ttlv.TypeLongInteger, three),
		leaf("CryptographicUsageMask", ttlv.TypeInteger, uint32(kmip.UsageSign)))
	assertReason(t, item, kmip.ReasonIncompatibleCryptographicUsageMask)
	assert.True(t, ttlv.Equal(structure("ResponsePayload", leaf("CryptographicUsageMask", ttlv.TypeInteger, uint32(kmip.UsageSign))),
		item.Child(tag("ResponsePayload"))), "only the denied values, no identifier (§6.1.7)")
}

func attributes() *services.KeyAttributes {
	when := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	return &services.KeyAttributes{ID: objectID, Attributes: []kmip.Attribute{
		{Name: "UniqueIdentifier", Value: objectID},
		{Name: "ObjectType", Value: kmip.PrivateKey},
		{Name: "CryptographicAlgorithm", Value: kmip.RSA},
		{Name: "CryptographicLength", Value: int32(2048)},
		{Name: "CryptographicUsageMask", Value: kmip.UsageSign},
		{Name: "State", Value: kmip.StatePreActive},
		{Name: "Name", Value: kmip.Name{Value: "k", Type: kmip.NameTypeUninterpretedTextString}},
		{Name: "AlternativeName", Value: kmip.Name{Value: "a", Type: kmip.NameTypeUninterpretedTextString}},
		{Name: "ObjectGroup", Value: "g"},
		{Name: "ObjectGroup", Index: 1, Value: "h"},
		{Name: "Link", Value: kmip.Link{Type: kmip.LinkPublicKey, LinkedObjectID: "pub"}},
		{Name: "InitialDate", Value: when},
		{Name: "LastChangeDate", Value: when},
		{Name: "OriginalCreationDate", Value: when},
		{Name: "RevocationReason", Value: kmip.RevocationReason{Code: kmip.RevocationSuperseded, Message: "m"}},
		{Name: "UsageLimits", Value: kmip.UsageLimits{Total: 10, Count: 9, Unit: kmip.UnitObject}},
		{Name: "Sensitive", Value: false},
	}}
}

func TestGetAttributes(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, services.GetKeyAttributesInput{KeyActionInput: byObject, Names: []string{"State", "Name"}}).
		Return(attributes(), nil)
	payload := assertSuccess(t, send(svc, kmip.OpGetAttributes, uid(),
		leaf("AttributeReference", ttlv.TypeEnumeration, uint32(tag("State"))),
		leaf("AttributeReference", ttlv.TypeEnumeration, uint32(tag("Name"))),
		structure("AttributeReference", leaf("VendorIdentification", ttlv.TypeTextString, "x"), leaf("AttributeName", ttlv.TypeTextString, "y"))))
	require.Equal(t, objectID, payload.Child(tag("UniqueIdentifier")).Value)
	attrs := payload.Child(tag("Attributes"))
	require.NotNil(t, attrs)
	require.Len(t, attrs.Children, 17, "every attribute the service returned, encoded")

	byTag := map[ttlv.Tag][]*ttlv.Node{}
	for _, c := range attrs.Children {
		byTag[c.Tag] = append(byTag[c.Tag], c)
	}
	assert.True(t, ttlv.Equal(leaf("State", ttlv.TypeEnumeration, uint32(kmip.StatePreActive)), byTag[tag("State")][0]))
	assert.True(t, ttlv.Equal(leaf("CryptographicUsageMask", ttlv.TypeInteger, uint32(kmip.UsageSign)), byTag[tag("CryptographicUsageMask")][0]))
	assert.True(t, ttlv.Equal(leaf("CryptographicLength", ttlv.TypeInteger, int32(2048)), byTag[tag("CryptographicLength")][0]))
	assert.True(t, ttlv.Equal(structure("Name", leaf("NameValue", ttlv.TypeTextString, "k"), leaf("NameType", ttlv.TypeEnumeration, uint32(1))), byTag[tag("Name")][0]))
	assert.True(t, ttlv.Equal(structure("AlternativeName", leaf("AlternativeNameValue", ttlv.TypeTextString, "a"),
		leaf("AlternativeNameType", ttlv.TypeEnumeration, uint32(1))), byTag[tag("AlternativeName")][0]))
	assert.Len(t, byTag[tag("ObjectGroup")], 2)
	assert.True(t, ttlv.Equal(structure("Link", leaf("LinkType", ttlv.TypeEnumeration, uint32(0x102)), leaf("LinkedObjectIdentifier", ttlv.TypeTextString, "pub")), byTag[tag("Link")][0]))
	assert.True(t, ttlv.Equal(structure("RevocationReason", leaf("RevocationReasonCode", ttlv.TypeEnumeration, uint32(kmip.RevocationSuperseded)),
		leaf("RevocationMessage", ttlv.TypeTextString, "m")), byTag[tag("RevocationReason")][0]))
	assert.True(t, ttlv.Equal(structure("UsageLimits", leaf("UsageLimitsTotal", ttlv.TypeLongInteger, int64(10)),
		leaf("UsageLimitsCount", ttlv.TypeLongInteger, int64(9)), leaf("UsageLimitsUnit", ttlv.TypeEnumeration, uint32(kmip.UnitObject))), byTag[tag("UsageLimits")][0]))
	assert.True(t, ttlv.Equal(leaf("Sensitive", ttlv.TypeBoolean, false), byTag[tag("Sensitive")][0]))
}

// The attributes C3 supports come out with the tags and types the OASIS vectors expect (AKLC-M-1-21, GetAttributes of the
// private key), so the vectors can match them once C4 creates objects.
func TestGetAttributesResponseMatchesVectorShape(t *testing.T) {
	path := filepath.Join("..", "conformance", "testdata", "oasis", "kmip-v2.1", "profiles", "mandatory", "AKLC-M-1-21.xml")
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	msgs, err := kmipxml.Decode(f, kmipxml.Options{AllowSymbols: true})
	require.NoError(t, err)
	var expected *ttlv.Node
	for _, m := range msgs {
		bi := m.Child(tag("BatchItem"))
		if m.Tag == tag("ResponseMessage") && bi.Child(tag("Operation")).Value == uint32(kmip.OpGetAttributes) {
			expected = bi.Child(tag("ResponsePayload")).Child(tag("Attributes"))
			break
		}
	}
	require.NotNil(t, expected)

	svc := new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, mock.Anything).Return(attributes(), nil)
	ours := assertSuccess(t, send(svc, kmip.OpGetAttributes, uid())).Child(tag("Attributes"))
	compared := 0
	for _, want := range expected.Children {
		got := ours.Child(want.Tag)
		if got == nil {
			continue // Digest, KeyFormatType, RandomNumberGenerator: C4–C5
		}
		compared++
		assert.Equal(t, want.Type, got.Type, want.Tag.String())
		if want.Symbol == "" && want.Type == ttlv.TypeEnumeration {
			assert.Equal(t, want.Value, got.Value, want.Tag.String())
		}
	}
	assert.GreaterOrEqual(t, compared, 9)
}

func TestGetAttributesUnknownObject(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, mock.Anything).Return(nil, fmt.Errorf("%w: x", errs.ErrKeyNotFound))
	assertReason(t, send(svc, kmip.OpGetAttributes, uid()), kmip.ReasonItemNotFound)
}

// Asking only for attributes the KMS does not keep still names an object: an unknown one is Item Not Found, a known
// one answers no attributes (§6.1.20).
func TestGetAttributesOnlyUnsupportedStillNeedsTheObject(t *testing.T) {
	digest := leaf("AttributeReference", ttlv.TypeEnumeration, uint32(tag("Digest")))

	svc := new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, services.GetKeyAttributesInput{KeyActionInput: byObject}).
		Return(nil, fmt.Errorf("%w: x", errs.ErrKeyNotFound))
	assertReason(t, send(svc, kmip.OpGetAttributes, uid(), digest), kmip.ReasonItemNotFound)
	svc.AssertExpectations(t)

	svc = new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, services.GetKeyAttributesInput{KeyActionInput: byObject}).
		Return(&services.KeyAttributes{ID: objectID, Attributes: []kmip.Attribute{{Name: "State", Value: kmip.StateActive}}}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpGetAttributes, uid(), digest))
	assert.Empty(t, payload.Child(tag("Attributes")).Children, "the object's other attributes are not answered")
	svc.AssertExpectations(t)
}

func TestGetAttributeList(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, services.GetKeyAttributesInput{KeyActionInput: byObject}).Return(attributes(), nil)
	payload := assertSuccess(t, send(svc, kmip.OpGetAttributeList, uid()))
	refs := payload.All(tag("AttributeReference"))
	require.Len(t, refs, 16, "ObjectGroup listed once")
	assert.Equal(t, uint32(tag("UniqueIdentifier")), refs[0].Value)
	assert.Equal(t, ttlv.TypeEnumeration, refs[0].Type)
}

func TestResultErrorTable(t *testing.T) {
	for err, reason := range map[error]kmip.ResultReason{
		errs.ErrKeyNotFound:                kmip.ReasonItemNotFound,
		errs.ErrValidateBadRequest:         kmip.ReasonInvalidField,
		errs.ErrKeyWrongState:              kmip.ReasonWrongKeyLifecycleState,
		errs.ErrKeyStateChanged:            kmip.ReasonWrongKeyLifecycleState,
		errs.ErrKeyDestroyed:               kmip.ReasonObjectDestroyed,
		errs.ErrKeyUsageNotAllowed:         kmip.ReasonIncompatibleCryptographicUsageMask,
		errs.ErrKeyUsageLimitExceeded:      kmip.ReasonUsageLimitExceeded,
		errs.ErrKeyInUse:                   kmip.ReasonPermissionDenied,
		errs.ErrBadCryptographicParameters: kmip.ReasonBadCryptographicParameters,
		errs.ErrFeatureNotSupported:        kmip.ReasonFeatureNotSupported,
		errs.ErrCryptographicFailure:       kmip.ReasonCryptographicFailure,
	} {
		t.Run(err.Error(), func(t *testing.T) {
			svc := new(svcmock.MockKMSService)
			svc.On("DestroyKey", mock.Anything, byObject).Return(nil, fmt.Errorf("wrapped: %w", err))
			assertReason(t, send(svc, kmip.OpDestroy, uid()), reason)
		})
	}
	svc := new(svcmock.MockKMSService)
	svc.On("DestroyKey", mock.Anything, byObject).Return(nil, errors.New("database password is hunter2"))
	item := send(svc, kmip.OpDestroy, uid())
	assertReason(t, item, kmip.ReasonGeneralFailure)
	assert.NotContains(t, item.Child(tag("ResultMessage")).Value, "hunter2")
}

// An attribute the KMS does not keep (Digest arrives with C5) is absent from the answer, not an error (§6.1.20).
func TestGetAttributesOmitsUnsupportedAttributes(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, services.GetKeyAttributesInput{KeyActionInput: byObject, Names: []string{"State"}}).
		Return(&services.KeyAttributes{ID: objectID, Attributes: []kmip.Attribute{{Name: "State", Value: kmip.StateActive}}}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpGetAttributes, uid(),
		leaf("AttributeReference", ttlv.TypeEnumeration, uint32(tag("Digest"))),
		leaf("AttributeReference", ttlv.TypeEnumeration, uint32(tag("State")))))
	assert.Len(t, payload.Child(tag("Attributes")).Children, 1)
	svc.AssertExpectations(t)
}
