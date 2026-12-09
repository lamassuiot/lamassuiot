package ops_test

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func bytesLeaf(name string, b []byte) *ttlv.Node { return leaf(name, ttlv.TypeByteString, b) }

func TestEncryptMapsPayloadAndResponse(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	gcm := kmip.ModeGCM
	svc.On("EncryptMessage", mock.Anything, services.EncryptInput{KeyActionInput: byObject,
		Parameters: &kmip.CryptographicParameters{BlockCipherMode: &gcm}, Plaintext: []byte("data"), AAD: []byte("aad")}).
		Return(&models.EncryptOutput{Ciphertext: []byte("ct"), IV: []byte("iv"), Tag: []byte("tag"), Mode: kmip.ModeGCM}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpEncrypt, uid(),
		structure("CryptographicParameters", enumLeaf("BlockCipherMode", uint32(kmip.ModeGCM))),
		bytesLeaf("Data", []byte("data")), bytesLeaf("AuthenticatedEncryptionAdditionalData", []byte("aad"))))
	assert.Equal(t, objectID, payload.Child(tag("UniqueIdentifier")).Value)
	assert.Equal(t, []byte("ct"), payload.Child(tag("Data")).Value)
	assert.Equal(t, []byte("iv"), payload.Child(tag("IVCounterNonce")).Value)
	assert.Equal(t, []byte("tag"), payload.Child(tag("AuthenticatedEncryptionTag")).Value)
	svc.AssertExpectations(t)
}

// CS-BC-M-1-21 step 1: ECB has neither IV nor tag in the response.
func TestEncryptECBResponseHasDataOnly(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("EncryptMessage", mock.Anything, mock.Anything).Return(&models.EncryptOutput{Ciphertext: []byte("ct"), Mode: kmip.ModeECB}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpEncrypt, uid(), bytesLeaf("Data", make([]byte, 16))))
	assert.Len(t, payload.Children, 2)
	assert.Nil(t, payload.Child(tag("IVCounterNonce")))
}

func TestDecryptMapsPayloadAndResponse(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("DecryptMessage", mock.Anything, services.DecryptInput{KeyActionInput: byObject, Ciphertext: []byte("ct"),
		IV: []byte("iv"), Tag: []byte("tag"), AAD: []byte("aad")}).Return(&models.DecryptOutput{Plaintext: []byte("data")}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpDecrypt, uid(), bytesLeaf("Data", []byte("ct")), bytesLeaf("IVCounterNonce", []byte("iv")),
		bytesLeaf("AuthenticatedEncryptionAdditionalData", []byte("aad")), bytesLeaf("AuthenticatedEncryptionTag", []byte("tag"))))
	assert.Equal(t, []byte("data"), payload.Child(tag("Data")).Value)
	svc.AssertExpectations(t)
}

// A Cryptographic Parameters field the KMS does not read reaches the policy, which refuses it.
func TestCryptographicParametersKeepUnknownFields(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("EncryptMessage", mock.Anything, mock.Anything).Return(nil, errs.ErrBadCryptographicParameters)
	assertReason(t, send(svc, kmip.OpEncrypt, uid(), bytesLeaf("Data", []byte("d")),
		structure("CryptographicParameters", leaf("CounterLength", ttlv.TypeInteger, int32(32)))), kmip.ReasonBadCryptographicParameters)
	in := svc.Calls[0].Arguments.Get(1).(services.EncryptInput)
	assert.Equal(t, []string{"CounterLength"}, in.Parameters.Other)
}

// Multi-part operations are a non-goal: refused before the service.
func TestStreamingRefused(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	assertReason(t, send(svc, kmip.OpEncrypt, uid(), bytesLeaf("Data", []byte("d")), leaf("InitIndicator", ttlv.TypeBoolean, true)), kmip.ReasonFeatureNotSupported)
	assertReason(t, send(svc, kmip.OpDecrypt, uid(), bytesLeaf("Data", []byte("d")), bytesLeaf("CorrelationValue", []byte("c"))), kmip.ReasonFeatureNotSupported)
	svc.AssertNotCalled(t, "EncryptMessage", mock.Anything, mock.Anything)
}

func keyAlgorithm(svc *svcmock.MockKMSService, alg kmip.CryptographicAlgorithm) {
	svc.On("GetKeyAttributes", mock.Anything, services.GetKeyAttributesInput{KeyActionInput: byObject, Names: []string{"CryptographicAlgorithm"}}).
		Return(&services.KeyAttributes{ID: objectID, Attributes: []kmip.Attribute{{Name: "CryptographicAlgorithm", Value: alg}}}, nil)
}

func TestSign(t *testing.T) {
	sig := kmip.SigSHA256WithRSA
	svc := new(svcmock.MockKMSService)
	keyAlgorithm(svc, kmip.RSA)
	svc.On("SignMessage", mock.Anything, services.SignMessageInput{ObjectID: objectID, Algorithm: "RSASSA_PKCS1_V1_5_SHA_256",
		Message: []byte("m"), MessageType: models.Raw}).Return(&models.MessageSignature{Signature: []byte("s")}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpSign, uid(),
		structure("CryptographicParameters", enumLeaf("DigitalSignatureAlgorithm", uint32(sig))), bytesLeaf("Data", []byte("m"))))
	assert.Equal(t, []byte("s"), payload.Child(tag("SignatureData")).Value)
	svc.AssertExpectations(t)

	svc = new(svcmock.MockKMSService)
	keyAlgorithm(svc, kmip.ECDSA)
	svc.On("SignMessage", mock.Anything, services.SignMessageInput{ObjectID: objectID, Algorithm: "ECDSA_SHA_256",
		Message: []byte("digest"), MessageType: models.Hashed}).Return(&models.MessageSignature{Signature: []byte("s")}, nil)
	assertSuccess(t, send(svc, kmip.OpSign, uid(), bytesLeaf("DigestedData", []byte("digest"))))
	svc.AssertExpectations(t)
}

func TestSignSHA1Refused(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	keyAlgorithm(svc, kmip.RSA)
	assertReason(t, send(svc, kmip.OpSign, uid(),
		structure("CryptographicParameters", enumLeaf("HashingAlgorithm", uint32(kmip.HashSHA1))), bytesLeaf("Data", []byte("m"))),
		kmip.ReasonBadCryptographicParameters)
	svc.AssertNotCalled(t, "SignMessage", mock.Anything, mock.Anything)
}

func TestSignatureVerify(t *testing.T) {
	for valid, indicator := range map[bool]string{true: "Valid", false: "Invalid"} {
		svc := new(svcmock.MockKMSService)
		keyAlgorithm(svc, kmip.ECDSA)
		svc.On("VerifySignature", mock.Anything, services.VerifySignInput{ObjectID: objectID, Algorithm: "ECDSA_SHA_384",
			Message: []byte("m"), Signature: []byte("s"), MessageType: models.Raw}).Return(&models.MessageValidation{Valid: valid}, nil)
		payload := assertSuccess(t, send(svc, kmip.OpSignatureVerify, uid(),
			structure("CryptographicParameters", enumLeaf("HashingAlgorithm", uint32(kmip.HashSHA384))),
			bytesLeaf("Data", []byte("m")), bytesLeaf("SignatureData", []byte("s"))))
		want, ok := ttlv.EnumByName(tag("ValidityIndicator"), indicator)
		require.True(t, ok)
		assert.EqualValues(t, want, payload.Child(tag("ValidityIndicator")).Value)
	}
}

func TestGetAttributesEncodesCryptographicParameters(t *testing.T) {
	ecb := kmip.ModeECB
	svc := new(svcmock.MockKMSService)
	svc.On("GetKeyAttributes", mock.Anything, mock.Anything).Return(&services.KeyAttributes{ID: objectID, Attributes: []kmip.Attribute{
		{Name: "CryptographicParameters", Value: kmip.CryptographicParameters{BlockCipherMode: &ecb}}}}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpGetAttributes, uid()))
	params := payload.Child(tag("Attributes")).Child(tag("CryptographicParameters"))
	require.NotNil(t, params)
	assert.EqualValues(t, kmip.ModeECB, params.Child(tag("BlockCipherMode")).Value)
}

// Sign or Signature Verify on an AES object is a usage mismatch, as Encrypt on an RSA object is (final review, minor).
func TestSignOnAnAESObjectIsIncompatibleUsage(t *testing.T) {
	for _, op := range []kmip.Operation{kmip.OpSign, kmip.OpSignatureVerify} {
		svc := new(svcmock.MockKMSService)
		keyAlgorithm(svc, kmip.AES)
		assertReason(t, send(svc, op, uid(), bytesLeaf("Data", []byte("m")), bytesLeaf("SignatureData", []byte("s"))),
			kmip.ReasonIncompatibleCryptographicUsageMask)
		svc.AssertNotCalled(t, "SignMessage", mock.Anything, mock.Anything)
		svc.AssertNotCalled(t, "VerifySignature", mock.Anything, mock.Anything)
	}
}

// The IV/Counter/Nonce is returned only when the server generated it (§6.1.19): a caller IV is not echoed.
func TestEncryptDoesNotEchoTheCallerIV(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("EncryptMessage", mock.Anything, mock.Anything).Return(&models.EncryptOutput{Ciphertext: []byte("ct"), IV: []byte("caller-iv-16byte"), Mode: kmip.ModeCBC}, nil)
	payload := assertSuccess(t, send(svc, kmip.OpEncrypt, uid(), bytesLeaf("Data", make([]byte, 16)), bytesLeaf("IVCounterNonce", []byte("caller-iv-16byte"))))
	assert.Nil(t, payload.Child(tag("IVCounterNonce")))
}
