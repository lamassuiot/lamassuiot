package auditpub

import (
	"context"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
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
		"RestrictKey": func(s services.KMSService) error {
			_, err := s.RestrictKey(context.Background(), services.RestrictKeyInput{})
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
