package ops_test

import (
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const publicObjectID = "22222222-2222-4222-8222-222222222222"

func enumLeaf(name string, v uint32) *ttlv.Node { return leaf(name, ttlv.TypeEnumeration, v) }

func name(v string) *ttlv.Node {
	return structure("Name", leaf("NameValue", ttlv.TypeTextString, v), enumLeaf("NameType", 1))
}

func mask(m kmip.UsageMask) *ttlv.Node {
	return leaf("CryptographicUsageMask", ttlv.TypeInteger, uint32(m))
}

func aesAttributes(extra ...*ttlv.Node) *ttlv.Node {
	return structure("Attributes", append([]*ttlv.Node{enumLeaf("CryptographicAlgorithm", uint32(kmip.AES)),
		leaf("CryptographicLength", ttlv.TypeInteger, int32(256)), mask(kmip.UsageEncrypt | kmip.UsageDecrypt)}, extra...)...)
}

func symmetricType() *ttlv.Node { return enumLeaf("ObjectType", uint32(kmip.SymmetricKey)) }

func usage(m kmip.UsageMask) *kmip.UsageMask { return &m }

// SKLC-M-1-21 step 0: no Activation Date, so the key is created Pre-Active.
func TestCreateAES(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("CreateKey", mock.Anything, services.CreateKeyInput{Algorithm: "AES", Size: 256, Name: "SKLC-M-1-21", PreActive: true,
		UsageMask: usage(kmip.UsageEncrypt | kmip.UsageDecrypt)}).Return(&models.Key{ID: objectID}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpCreate, symmetricType(), aesAttributes(name("SKLC-M-1-21"))))
	assert.EqualValues(t, kmip.SymmetricKey, payload.Child(tag("ObjectType")).Value)
	assert.Equal(t, objectID, payload.Child(tag("UniqueIdentifier")).Value)
	svc.AssertExpectations(t)
}

func TestCreateWithActivationDateGroupsAndLimits(t *testing.T) {
	when := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	svc := new(svcmock.MockKMSService)
	svc.On("CreateKey", mock.Anything, mock.Anything).Return(&models.Key{ID: objectID}, nil)
	assertSuccess(t, send(svc, kmip.OpCreate, symmetricType(), aesAttributes(
		leaf("ActivationDate", ttlv.TypeDateTime, when),
		leaf("ObjectGroup", ttlv.TypeTextString, "telemetry"),
		structure("UsageLimits", leaf("UsageLimitsTotal", ttlv.TypeLongInteger, int64(10)), leaf("UsageLimitsCount", ttlv.TypeLongInteger, int64(10)), enumLeaf("UsageLimitsUnit", uint32(kmip.UnitObject))),
	)))
	in := svc.Calls[0].Arguments.Get(1).(services.CreateKeyInput)
	require.NotNil(t, in.ActivationDate)
	assert.True(t, when.Equal(*in.ActivationDate))
	assert.Equal(t, []string{"telemetry"}, in.Tags)
	assert.Equal(t, &kmip.UsageLimits{Total: 10, Count: 10, Unit: kmip.UnitObject}, in.UsageLimits)
	assert.Empty(t, in.Name, "no Name: the object has none")
}

// CS-BC-M-1-21 step 0: the key's default Cryptographic Parameters.
func TestCreateStoresCryptographicParameters(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("CreateKey", mock.Anything, mock.Anything).Return(&models.Key{ID: objectID}, nil)
	assertSuccess(t, send(svc, kmip.OpCreate, symmetricType(), aesAttributes(
		structure("CryptographicParameters", enumLeaf("BlockCipherMode", uint32(kmip.ModeECB))))))
	in := svc.Calls[0].Arguments.Get(1).(services.CreateKeyInput)
	require.NotNil(t, in.Parameters)
	assert.Equal(t, kmip.ModeECB, *in.Parameters.BlockCipherMode)
	assert.Empty(t, in.Parameters.Other)
}

// Nothing is silently dropped on create (D21): QS-M-2's Quantum Safe, a vendor attribute, any attribute the KMS does not
// keep.
func TestCreateRefusesUnknownAttribute(t *testing.T) {
	for label, attr := range map[string]*ttlv.Node{
		"QuantumSafe":      leaf("QuantumSafe", ttlv.TypeBoolean, true),
		"ProtectionLevel":  enumLeaf("ProtectionLevel", 1),
		"vendor attribute": structure("Attribute", leaf("VendorIdentification", ttlv.TypeTextString, "x"), leaf("AttributeName", ttlv.TypeTextString, "ID"), leaf("AttributeValue", ttlv.TypeTextString, "1")),
		"two names":        name("second"),
	} {
		t.Run(label, func(t *testing.T) {
			svc := new(svcmock.MockKMSService)
			attrs := aesAttributes(attr)
			if label == "two names" {
				attrs = aesAttributes(name("first"), attr)
			}
			assertReason(t, send(svc, kmip.OpCreate, symmetricType(), attrs), kmip.ReasonInvalidAttribute)
			svc.AssertNotCalled(t, "CreateKey", mock.Anything, mock.Anything)
		})
	}
}

func TestCreateMakesSymmetricKeysOnly(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	assertReason(t, send(svc, kmip.OpCreate, enumLeaf("ObjectType", uint32(kmip.PrivateKey)), aesAttributes()), kmip.ReasonInvalidField)
	rsa := structure("Attributes", enumLeaf("CryptographicAlgorithm", uint32(kmip.RSA)), leaf("CryptographicLength", ttlv.TypeInteger, int32(2048)))
	assertReason(t, send(svc, kmip.OpCreate, symmetricType(), rsa), kmip.ReasonInvalidField)
	assertReason(t, send(svc, kmip.OpCreate, symmetricType()), kmip.ReasonInvalidField)
	svc.AssertNotCalled(t, "CreateKey", mock.Anything, mock.Anything)
}

// AKLC-O-1-21 step 0: each object gets its own Name and mask.
func TestCreateKeyPairNames(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("CreateKey", mock.Anything, services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "AKLC-O-1-21-private",
		PublicName: "AKLC-O-1-21-public", PreActive: true, UsageMask: usage(kmip.UsageSign), PublicUsageMask: usage(kmip.UsageVerify)}).
		Return(&models.Key{ID: objectID, PublicKeyID: publicObjectID}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpCreateKeyPair,
		structure("CommonAttributes", enumLeaf("CryptographicAlgorithm", uint32(kmip.RSA)), leaf("CryptographicLength", ttlv.TypeInteger, int32(2048))),
		structure("PrivateKeyAttributes", name("AKLC-O-1-21-private"), mask(kmip.UsageSign)),
		structure("PublicKeyAttributes", name("AKLC-O-1-21-public"), mask(kmip.UsageVerify))))
	assert.Equal(t, objectID, payload.Child(tag("PrivateKeyUniqueIdentifier")).Value)
	assert.Equal(t, publicObjectID, payload.Child(tag("PublicKeyUniqueIdentifier")).Value)
	svc.AssertExpectations(t)
}

func TestCreateKeyPairEC(t *testing.T) {
	p256, ok := ttlv.EnumByName(tag("RecommendedCurve"), "P_256")
	require.True(t, ok)
	svc := new(svcmock.MockKMSService)
	svc.On("CreateKey", mock.Anything, mock.Anything).Return(&models.Key{ID: objectID, PublicKeyID: publicObjectID}, nil)
	assertSuccess(t, send(svc, kmip.OpCreateKeyPair,
		structure("CommonAttributes", enumLeaf("CryptographicAlgorithm", uint32(kmip.EC)),
			structure("CryptographicDomainParameters", enumLeaf("RecommendedCurve", p256)))))
	in := svc.Calls[0].Arguments.Get(1).(services.CreateKeyInput)
	assert.Equal(t, "EC", in.Algorithm)
	assert.Equal(t, 256, in.Size)
}

// A curve on an AES key, or a curve and a length together, is refused: nothing is silently dropped (D21).
func TestCreateRefusesMisplacedCurve(t *testing.T) {
	p256, ok := ttlv.EnumByName(tag("RecommendedCurve"), "P_256")
	require.True(t, ok)
	curve := structure("CryptographicDomainParameters", enumLeaf("RecommendedCurve", p256))
	svc := new(svcmock.MockKMSService)
	assertReason(t, send(svc, kmip.OpCreate, symmetricType(), aesAttributes(curve)), kmip.ReasonInvalidAttribute)
	assertReason(t, send(svc, kmip.OpCreateKeyPair, structure("CommonAttributes", enumLeaf("CryptographicAlgorithm", uint32(kmip.EC)),
		leaf("CryptographicLength", ttlv.TypeInteger, int32(384)), curve)), kmip.ReasonInvalidAttribute)
	svc.AssertNotCalled(t, "CreateKey", mock.Anything, mock.Anything)
}

// A key spec the system crypto policy refuses is a client error: Invalid Field, with the rule in the message.
func TestCreateRefusedByCryptoPolicy(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("CreateKey", mock.Anything, mock.Anything).Return((*models.Key)(nil),
		fmt.Errorf("%w: AES 128 is restricted by the system crypto policy (AES below 256)", errs.ErrCryptoPolicyViolation))
	assertReason(t, send(svc, kmip.OpCreate, symmetricType(), aesAttributes(name("weak"))), kmip.ReasonInvalidField)
}
