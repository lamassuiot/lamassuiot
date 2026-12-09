package auditpub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Every lifecycle operation and Check leaves an audit record, failed or not (C3, threat model REQ-03).
func TestKMSAuditRecordsLifecycleOperations(t *testing.T) {
	calls := map[string]func(services.KMSService) error{
		"ActivateKey": func(s services.KMSService) error {
			_, err := s.ActivateKey(context.Background(), services.KeyActionInput{})
			return err
		},
		"RevokeKey": func(s services.KMSService) error {
			_, err := s.RevokeKey(context.Background(), services.RevokeKeyInput{})
			return err
		},
		"DestroyKey": func(s services.KMSService) error {
			_, err := s.DestroyKey(context.Background(), services.KeyActionInput{})
			return err
		},
		"CheckKey": func(s services.KMSService) error {
			_, err := s.CheckKey(context.Background(), services.CheckKeyInput{})
			return err
		},
	}
	outputs := map[string]any{"CheckKey": &services.CheckKeyOutput{}}
	for method, call := range calls {
		for _, failure := range []error{nil, errors.New("refused")} {
			t.Run(method, func(t *testing.T) {
				next := new(svcmock.MockKMSService)
				var out any = &models.Key{}
				if o, ok := outputs[method]; ok {
					out = o
				}
				next.On(method, mock.Anything, mock.Anything).Return(out, failure)
				pub := new(CloudEventPublisherMock)
				pub.On("PublishCloudEvent", mock.Anything, mock.Anything)
				svc := NewKMSAuditEventBusPublisher(AuditPublisher{ICloudEventPublisher: pub})(next)

				err := call(svc)
				assert.Equal(t, failure, err)
				pub.AssertNumberOfCalls(t, "PublishCloudEvent", 1)
			})
		}
	}
}

// Encrypt and Decrypt are audited with the key, the mode and the input length: never the data (C4 D17).
func TestKMSAuditEncryptHasNoData(t *testing.T) {
	secret := []byte("very secret telemetry")
	next := new(svcmock.MockKMSService)
	next.On("EncryptMessage", mock.Anything, mock.Anything).Return(&models.EncryptOutput{Ciphertext: []byte("CIPHERTEXT-BYTES"), IV: []byte("IV-BYTES-123"), Tag: []byte("TAG-BYTES-123456")}, nil)
	next.On("DecryptMessage", mock.Anything, mock.Anything).Return(&models.DecryptOutput{Plaintext: secret}, nil)
	var published []string
	pub := new(CloudEventPublisherMock)
	pub.On("PublishCloudEvent", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		b, _ := json.Marshal(args.Get(1))
		published = append(published, string(b))
	})
	svc := NewKMSAuditEventBusPublisher(AuditPublisher{ICloudEventPublisher: pub})(next)

	_, err := svc.EncryptMessage(context.Background(), services.EncryptInput{KeyActionInput: services.KeyActionInput{Identifier: "k1"}, Plaintext: secret, AAD: []byte("AAD-BYTES")})
	assert.NoError(t, err)
	_, err = svc.DecryptMessage(context.Background(), services.DecryptInput{KeyActionInput: services.KeyActionInput{Identifier: "k1"}, Ciphertext: []byte("CIPHERTEXT-BYTES"), IV: []byte("IV-BYTES-123"), Tag: []byte("TAG-BYTES-123456")})
	assert.NoError(t, err)

	require.Len(t, published, 2)
	for _, p := range published {
		assert.Contains(t, p, "k1")
		for _, data := range [][]byte{secret, []byte("CIPHERTEXT-BYTES"), []byte("IV-BYTES-123"), []byte("TAG-BYTES-123456"), []byte("AAD-BYTES")} {
			assert.NotContains(t, p, string(data))
			assert.NotContains(t, p, base64.StdEncoding.EncodeToString(data))
		}
	}
	assert.Contains(t, published[0], `"length":21`)
}
