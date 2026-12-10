package eventpub

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// KMS test configuration
var kmsTestConfig = EventTestConfig[services.KMSService, *svcmock.MockKMSService]{
	NewPublisher: func(pub *CloudEventPublisherMock) func(services.KMSService) services.KMSService {
		return NewKMSEventBusPublisher(pub)
	},
	CreateMockService: func() *svcmock.MockKMSService {
		return new(svcmock.MockKMSService)
	},
}

// Convenience wrappers for KMS testing
func kmsWithoutErrors[E any, O any](t *testing.T, method string, input E, event models.EventType, expectedOutput O, extra ...func(*svcmock.MockKMSService)) {
	WithoutErrors(t, kmsTestConfig, method, input, event, expectedOutput, extra...)
}

func kmsWithErrors[E any, O any](t *testing.T, method string, input E, event models.EventType, expectedOutput O, extra ...func(*svcmock.MockKMSService)) {
	WithErrors(t, kmsTestConfig, method, input, event, expectedOutput, extra...)
}

func kmsWithoutErrorsSingleResult[E any](t *testing.T, method string, input E, event models.EventType, extra ...func(*svcmock.MockKMSService)) {
	WithoutErrorsSingleResult(t, kmsTestConfig, method, input, event, extra...)
}

func kmsWithErrorsSingleResult[E any](t *testing.T, method string, input E, event models.EventType, extra ...func(*svcmock.MockKMSService)) {
	WithErrorsSingleResult(t, kmsTestConfig, method, input, event, extra...)
}

func TestKMSEventPublisher(t *testing.T) {
	var testcases = []struct {
		name string
		test func(t *testing.T)
	}{
		{
			name: "CreateKey with errors - Not fire event",
			test: func(t *testing.T) {
				kmsWithErrors(t, "CreateKey", services.CreateKeyInput{}, models.EventCreateKMSKey, &models.Key{})
			},
		},
		{
			name: "CreateKey without errors - fire event",
			test: func(t *testing.T) {
				kmsWithoutErrors(t, "CreateKey", services.CreateKeyInput{}, models.EventCreateKMSKey, &models.Key{})
			},
		},
		{
			name: "ActivateKey with errors - Not fire event",
			test: func(t *testing.T) {
				kmsWithErrors(t, "ActivateKey", services.KeyActionInput{}, models.EventActivateKMSKey, &models.Key{})
			},
		},
		{
			name: "ActivateKey without errors - fire event",
			test: func(t *testing.T) {
				kmsWithoutErrors(t, "ActivateKey", services.KeyActionInput{}, models.EventActivateKMSKey, &models.Key{ID: "k"})
			},
		},
		{
			name: "RevokeKey with errors - Not fire event",
			test: func(t *testing.T) {
				kmsWithErrors(t, "RevokeKey", services.RevokeKeyInput{}, models.EventRevokeKMSKey, &models.Key{})
			},
		},
		{
			name: "RevokeKey without errors - fire event",
			test: func(t *testing.T) {
				kmsWithoutErrors(t, "RevokeKey", services.RevokeKeyInput{}, models.EventRevokeKMSKey, &models.Key{ID: "k"})
			},
		},
		{
			name: "DestroyKey with errors - Not fire event",
			test: func(t *testing.T) {
				kmsWithErrors(t, "DestroyKey", services.KeyActionInput{}, models.EventDestroyKMSKey, &models.Key{})
			},
		},
		{
			name: "DestroyKey without errors - fire event",
			test: func(t *testing.T) {
				kmsWithoutErrors(t, "DestroyKey", services.KeyActionInput{}, models.EventDestroyKMSKey, &models.Key{ID: "k"})
			},
		},
		{
			name: "SignMessage with errors - Not fire event",
			test: func(t *testing.T) {
				kmsWithErrors(t, "SignMessage", services.SignMessageInput{}, models.EventSignMessageKMSKey, &models.MessageSignature{})
			},
		},
		{
			name: "SignMessage without errors - fire event",
			test: func(t *testing.T) {
				kmsWithoutErrors(t, "SignMessage", services.SignMessageInput{}, models.EventSignMessageKMSKey, &models.MessageSignature{})
			},
		},
		{
			name: "VerifySignature with errors - Not fire event",
			test: func(t *testing.T) {
				kmsWithErrors(t, "VerifySignature", services.VerifySignInput{}, models.EventVerifySignatureKMSKey, &models.MessageValidation{})
			},
		},
		{
			name: "VerifySignature without errors - fire event",
			test: func(t *testing.T) {
				kmsWithoutErrors(t, "VerifySignature", services.VerifySignInput{}, models.EventVerifySignatureKMSKey, &models.MessageValidation{})
			},
		},
		{
			name: "ImportKey with errors - Not fire event",
			test: func(t *testing.T) {
				kmsWithErrors(t, "ImportKey", services.ImportKeyInput{}, models.EventImportKMSKey, &models.Key{})
			},
		},
		{
			name: "ImportKey without errors - fire event",
			test: func(t *testing.T) {
				kmsWithoutErrors(t, "ImportKey", services.ImportKeyInput{}, models.EventImportKMSKey, &models.Key{})
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, tc.test)
	}
}

// Encrypt and Decrypt publish no event-bus event (C4 D17): they would carry nothing but volume.
func TestKMSEncryptDecryptPublishNoEvent(t *testing.T) {
	next := new(svcmock.MockKMSService)
	next.On("EncryptMessage", mock.Anything, mock.Anything).Return(&models.EncryptOutput{}, nil)
	next.On("DecryptMessage", mock.Anything, mock.Anything).Return(&models.DecryptOutput{}, nil)
	pub := new(CloudEventPublisherMock)
	svc := NewKMSEventBusPublisher(pub)(next)

	_, err := svc.EncryptMessage(context.Background(), services.EncryptInput{})
	assert.NoError(t, err)
	_, err = svc.DecryptMessage(context.Background(), services.DecryptInput{})
	assert.NoError(t, err)
	pub.AssertNotCalled(t, "PublishCloudEvent", mock.Anything, mock.Anything)
}

// Crypto profile writes publish crypto_profile.* events; a failed write publishes nothing.
func TestKMSCryptoProfileEvents(t *testing.T) {
	kmsWithErrors(t, "CreateCryptoProfile", services.CreateCryptoProfileInput{}, models.EventCreateCryptoProfile, &models.CryptoProfile{})
	kmsWithoutErrors(t, "CreateCryptoProfile", services.CreateCryptoProfileInput{}, models.EventCreateCryptoProfile, &models.CryptoProfile{ID: "p"})
	prev := func(m *svcmock.MockKMSService) {
		m.On("GetCryptoProfile", mock.Anything, mock.Anything).Return(&models.CryptoProfile{ID: "p"}, nil)
	}
	kmsWithErrors(t, "UpdateCryptoProfile", services.UpdateCryptoProfileInput{ID: "p"}, models.EventUpdateCryptoProfile, &models.CryptoProfile{}, prev)
	kmsWithoutErrors(t, "UpdateCryptoProfile", services.UpdateCryptoProfileInput{ID: "p"}, models.EventUpdateCryptoProfile, &models.CryptoProfile{ID: "p"}, prev)
	kmsWithErrorsSingleResult(t, "DeleteCryptoProfile", services.DeleteCryptoProfileInput{ID: "p"}, models.EventDeleteCryptoProfile, prev)
	kmsWithoutErrorsSingleResult(t, "DeleteCryptoProfile", services.DeleteCryptoProfileInput{ID: "p"}, models.EventDeleteCryptoProfile, prev)
}
