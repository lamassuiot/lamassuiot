package auditpub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAuditRecordOfASuccess(t *testing.T) {
	c := &captureAudit{}
	NewAuditPublisher(c).HandleServiceOutputAndPublishAuditRecord(context.Background(), models.EventCreateCAKey, map[string]string{"in": "x"}, nil, map[string]string{"out": "y"})

	require.Equal(t, "audit.ca.create", c.ctx.Value(core.LamassuContextKeyEventType))
	require.Equal(t, "ca.create", c.body.Action)
	require.Equal(t, OutcomeSuccess, c.body.Outcome)
	require.Nil(t, c.body.Error)
	require.Equal(t, map[string]string{"in": "x"}, c.body.Request)
	require.Equal(t, map[string]string{"out": "y"}, c.body.Result)
}

// A failure keeps the event type of the action: it is told apart by its
// outcome, and its error is classified.
func TestAuditRecordOfAFailure(t *testing.T) {
	c := &captureAudit{}
	err := fmt.Errorf("x: %w", errs.ErrCANotFound)
	NewAuditPublisher(c).HandleServiceOutputAndPublishAuditRecord(context.Background(), models.EventCreateCAKey, map[string]string{"in": "x"}, err, map[string]string{"out": "y"})

	require.Equal(t, "audit.ca.create", c.ctx.Value(core.LamassuContextKeyEventType))
	require.Equal(t, OutcomeFailure, c.body.Outcome)
	require.Equal(t, &AuditError{Code: errs.CodeNotFound, Message: "x: CA not found"}, c.body.Error)
	require.Equal(t, map[string]string{"in": "x"}, c.body.Request)
	require.Nil(t, c.body.Result)

	encoded, jsonErr := json.Marshal(c.body)
	require.NoError(t, jsonErr)
	require.NotContains(t, string(encoded), `"result"`)
}

func TestAuditRecordOfAFailureWithEmptyMessage(t *testing.T) {
	c := &captureAudit{}
	NewAuditPublisher(c).HandleServiceOutputAndPublishAuditRecord(context.Background(), models.EventCreateCAKey, nil, errors.New(""), nil)

	require.Equal(t, OutcomeFailure, c.body.Outcome)
	require.Equal(t, &AuditError{Code: errs.CodeInternal, Message: ""}, c.body.Error)
}

func webhookDMS() *models.DMS {
	settings := models.DMSSettings{}
	webhook := &settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook
	webhook.Url = "https://webhook.example/authorize"
	webhook.Config.AuthJWTOptions.ClientSecret = "secret-oidc"
	webhook.Config.AuthMTLSOptions.KeyContent = "secret-key-content"
	webhook.Config.AuthMTLSOptions.KeyFile = "secret-key-file"
	webhook.Config.AuthApiKeyOptions.Key = "secret-api-key"
	return &models.DMS{ID: "dms1", Settings: settings}
}

// The settings of a DMS are audited, but never the credentials its external
// webhook uses, nor are the caller's values changed.
func TestDMSAuditRecordsCarryNoWebhookCredentials(t *testing.T) {
	dms := webhookDMS()
	calls := map[string]func(services.DMSManagerService) error{
		"CreateDMS": func(s services.DMSManagerService) error {
			_, err := s.CreateDMS(context.Background(), services.CreateDMSInput{ID: "dms1", Settings: dms.Settings})
			return err
		},
		"UpdateDMS": func(s services.DMSManagerService) error {
			_, err := s.UpdateDMS(context.Background(), services.UpdateDMSInput{ID: "dms1", Settings: &dms.Settings})
			return err
		},
		"BindIdentityToDevice": func(s services.DMSManagerService) error {
			_, err := s.BindIdentityToDevice(context.Background(), services.BindIdentityToDeviceInput{DeviceID: "dev1"})
			return err
		},
	}
	for method, call := range calls {
		t.Run(method, func(t *testing.T) {
			c := &captureAudit{}
			next := &svcmock.MockDMSManagerService{}
			if method == "BindIdentityToDevice" {
				next.On(method, mock.Anything, mock.Anything).Return(&models.BindIdentityToDeviceOutput{DMS: dms}, nil)
			} else {
				next.On(method, mock.Anything, mock.Anything).Return(dms, nil)
			}
			require.NoError(t, call(NewDmsAuditEventPublisher(*NewAuditPublisher(c))(next)))

			encoded, err := json.Marshal(c.body)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "secret-")
			require.Contains(t, string(encoded), "https://webhook.example/authorize")
			require.Equal(t, "secret-api-key", dms.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook.Config.AuthApiKeyOptions.Key)
		})
	}
}

func TestImportKeyAndImportCAAuditsCarryNoPrivateKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	secret, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	t.Run("ImportKey", func(t *testing.T) {
		c := &captureAudit{}
		next := &svcmock.MockKMSService{}
		next.On("ImportKey", mock.Anything, mock.Anything).Return(&models.Key{ID: "k1"}, nil)
		_, err := NewKMSAuditEventBusPublisher(*NewAuditPublisher(c))(next).ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: secret, Name: "k"})
		require.NoError(t, err)
		requireNoSecret(t, c.body, secret)
	})
	t.Run("ImportCA", func(t *testing.T) {
		c := &captureAudit{}
		next := &svcmock.MockCAService{}
		next.On("ImportCA", mock.Anything, mock.Anything).Return(&models.CACertificate{ID: "ca1"}, nil)
		cert := &models.X509Certificate{SerialNumber: big.NewInt(1)}
		_, err := NewCAAuditEventBusPublisher(*NewAuditPublisher(c))(next).ImportCA(context.Background(), services.ImportCAInput{CACertificate: cert, Key: secret})
		require.NoError(t, err)
		requireNoSecret(t, c.body, secret)
	})
}

func requireNoSecret(t *testing.T, body AuditBody, secret []byte) {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	plain, err := json.Marshal(secret)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), string(plain[1:len(plain)-1]))
}

// If the credentials cannot be removed, the record is still published, but
// without its request and result.
func TestAuditRecordWhenRedactionFails(t *testing.T) {
	type hiddenSecret struct {
		Secret string `audit:"redact"`
	}
	type unredactable struct{ *hiddenSecret }

	c := &captureAudit{}
	in := unredactable{&hiddenSecret{Secret: "secret"}}
	NewAuditPublisher(c).HandleServiceOutputAndPublishAuditRecord(context.Background(), models.EventCreateCAKey, in, nil, in)

	require.Equal(t, RedactionFailed, c.body.Redacted)
	require.Nil(t, c.body.Request)
	require.Nil(t, c.body.Result)
	require.Equal(t, OutcomeSuccess, c.body.Outcome)
	require.NotEmpty(t, c.body.Principals)
}
