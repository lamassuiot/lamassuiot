package auditpub

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/ThreeDotsLabs/watermill/message"
	bhelpers "github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type captureAudit struct {
	ctx  context.Context
	body AuditBody
}

func (c *captureAudit) PublishCloudEvent(ctx context.Context, payload any) {
	c.ctx = ctx
	c.body = payload.(AuditBody)
}

func TestAuditAlwaysIdentifiesActor(t *testing.T) {
	user := context.WithValue(context.Background(), core.LamassuContextKeyMatchedPrincipals, []string{"alice"})
	tests := []struct {
		name       string
		ctx        context.Context
		principals []string
	}{
		{"user", user, []string{"alice"}},
		{"job", helpers.InitJobContext("ca-crypto-monitor"), []string{"system:job:ca-crypto-monitor"}},
		{"startup", helpers.InitSystemContext("startup:authz"), []string{"system:startup:authz"}},
		{"missing identity", context.Background(), []string{"unknown"}},
		{"empty principal", context.WithValue(context.Background(), core.LamassuContextKeyMatchedPrincipals, []string{"", "  "}), []string{"unknown"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &captureAudit{}
			NewAuditPublisher(c).HandleServiceOutputAndPublishAuditRecord(tt.ctx, models.EventCreateCAKey, nil, nil, nil)
			require.Equal(t, tt.principals, c.body.Principals)
			encoded, err := json.Marshal(c.body)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "actor_type")
		})
	}
}

func TestAuditFailureRetainsAuditPrefix(t *testing.T) {
	c := &captureAudit{}
	NewAuditPublisher(c).HandleServiceOutputAndPublishAuditRecord(context.Background(), models.EventCreateCAKey, nil, errors.New("failed"), nil)
	require.Equal(t, "audit.ca.create.error", c.ctx.Value(core.LamassuContextKeyEventType))
}

type captureMessages struct{ messages []*message.Message }

func (c *captureMessages) Publish(_ string, messages ...*message.Message) error {
	c.messages = append(c.messages, messages...)
	return nil
}
func (c *captureMessages) Close() error { return nil }

func TestAuditMiddlewareSerializesUserAndJobActors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ctx       context.Context
		principal string
	}{
		{"user", context.WithValue(context.Background(), core.LamassuContextKeyMatchedPrincipals, []string{"alice"}), "alice"},
		{"job", helpers.InitJobContext("ca-crypto-monitor"), "system:job:ca-crypto-monitor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			messages := &captureMessages{}
			pub := &eventpub.CloudEventPublisher{Publisher: messages, Logger: logrus.NewEntry(logrus.New())}
			next := &svcmock.MockCAService{}
			next.On("CreateCA", mock.Anything, mock.Anything).Return(&models.CACertificate{}, nil)
			svc := NewCAAuditEventBusPublisher(*NewAuditPublisher(pub))(next)
			_, err := svc.CreateCA(tc.ctx, services.CreateCAInput{})
			require.NoError(t, err)
			require.Len(t, messages.messages, 1)
			event, err := helpers.ParseCloudEvent(messages.messages[0].Payload)
			require.NoError(t, err)
			require.Equal(t, "audit.ca.create", event.Type())
			var body AuditBody
			require.NoError(t, event.DataAs(&body))
			require.Equal(t, []string{tc.principal}, body.Principals)
			require.NotContains(t, string(event.Data()), "actor_type")
		})
	}
}

func TestServerKeyGenAuditsWithoutPublishingPrivateKey(t *testing.T) {
	c := &captureAudit{}
	next := &svcmock.MockDMSManagerService{}
	cert := &x509.Certificate{SerialNumber: big.NewInt(7)}
	secret := "private-key-must-not-be-in-audit"
	next.On("ServerKeyGen", mock.Anything, mock.Anything, "dms1").Return(cert, secret, nil)
	svc := NewDmsAuditEventPublisher(*NewAuditPublisher(c))(next)
	_, _, err := svc.ServerKeyGen(context.Background(), &x509.CertificateRequest{}, "dms1")
	require.NoError(t, err)
	require.Equal(t, "audit.dms.server-keygen", c.ctx.Value(core.LamassuContextKeyEventType))
	encoded, err := json.Marshal(c.body)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), secret)
	require.NotEmpty(t, c.body.Principals)
}

func TestDMSAuditDoesNotPublishWebhookSecrets(t *testing.T) {
	const secret = "my-webhook-secret"
	settings := models.DMSSettings{}
	config := &settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook.Config
	config.AuthApiKeyOptions.Key = secret
	config.AuthMTLSOptions.KeyContent = secret
	config.AuthJWTOptions.ClientSecret = secret
	dms := &models.DMS{ID: "dms1", Settings: settings}
	for _, method := range []string{"CreateDMS", "UpdateDMS", "UpdateDMSMetadata", "BindIdentityToDevice"} {
		t.Run(method, func(t *testing.T) {
			c := &captureAudit{}
			next := &svcmock.MockDMSManagerService{}
			if method == "BindIdentityToDevice" {
				next.On(method, mock.Anything, mock.Anything).Return(&models.BindIdentityToDeviceOutput{DMS: dms}, nil)
			} else {
				next.On(method, mock.Anything, mock.Anything).Return(dms, nil)
			}
			svc := NewDmsAuditEventPublisher(*NewAuditPublisher(c))(next)
			var err error
			switch method {
			case "CreateDMS":
				_, err = svc.CreateDMS(context.Background(), services.CreateDMSInput{ID: "dms1", Settings: settings})
			case "UpdateDMS":
				_, err = svc.UpdateDMS(context.Background(), services.UpdateDMSInput{ID: "dms1", Settings: &settings})
			case "UpdateDMSMetadata":
				_, err = svc.UpdateDMSMetadata(context.Background(), services.UpdateDMSMetadataInput{ID: "dms1"})
			case "BindIdentityToDevice":
				_, err = svc.BindIdentityToDevice(context.Background(), services.BindIdentityToDeviceInput{DeviceID: "dms1"})
			}
			require.NoError(t, err)
			encoded, err := json.Marshal(c.body)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), secret)
			require.Contains(t, string(encoded), "dms1")
		})
	}
}

// EST operations are not authorized by Authz: the audit record must carry the
// principal the DMS service authenticated while processing the request.
func TestESTAuditUsesThePrincipalAuthenticatedByTheService(t *testing.T) {
	for _, method := range []string{"Enroll", "Reenroll", "ServerKeyGen"} {
		t.Run(method, func(t *testing.T) {
			c := &captureAudit{}
			next := &svcmock.MockDMSManagerService{}
			authenticate := func(args mock.Arguments) {
				helpers.SetAuthenticatedPrincipal(args.Get(0).(context.Context), "x509:boot-01/1a-2b")
			}
			cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
			svc := NewDmsAuditEventPublisher(*NewAuditPublisher(c))(next)
			var err error
			switch method {
			case "Enroll":
				next.On(method, mock.Anything, mock.Anything, "dms1").Run(authenticate).Return(cert, nil)
				_, err = svc.Enroll(context.Background(), &x509.CertificateRequest{}, "dms1")
			case "Reenroll":
				next.On(method, mock.Anything, mock.Anything, "dms1").Run(authenticate).Return(cert, nil)
				_, err = svc.Reenroll(context.Background(), &x509.CertificateRequest{}, "dms1")
			case "ServerKeyGen":
				next.On(method, mock.Anything, mock.Anything, "dms1").Run(authenticate).Return(cert, "key", nil)
				_, _, err = svc.ServerKeyGen(context.Background(), &x509.CertificateRequest{}, "dms1")
			}
			require.NoError(t, err)
			require.Equal(t, []string{"x509:boot-01/1a-2b"}, c.body.Principals)
		})
	}
}

type auditsByType map[string][]string

func (a auditsByType) PublishCloudEvent(ctx context.Context, payload any) {
	a[ctx.Value(core.LamassuContextKeyEventType).(string)] = payload.(AuditBody).Principals
}

// EST operations bind the issued certificate to the device through the
// audited service: that nested audit record must carry the principal the EST
// operation authenticated too.
func TestBindIdentityAuditUsesThePrincipalAuthenticatedByTheESTOperation(t *testing.T) {
	for _, method := range []string{"Enroll", "Reenroll", "ServerKeyGen"} {
		t.Run(method, func(t *testing.T) {
			audits := auditsByType{}
			next := &svcmock.MockDMSManagerService{}
			svc := NewDmsAuditEventPublisher(*NewAuditPublisher(audits))(next)
			next.On("BindIdentityToDevice", mock.Anything, mock.Anything).Return(&models.BindIdentityToDeviceOutput{}, nil)
			authenticateAndBind := func(args mock.Arguments) {
				ctx := args.Get(0).(context.Context)
				helpers.SetAuthenticatedPrincipal(ctx, "x509:boot-01/1a-2b")
				_, err := svc.BindIdentityToDevice(ctx, services.BindIdentityToDeviceInput{DeviceID: "boot-01"})
				require.NoError(t, err)
			}
			cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
			var err error
			switch method {
			case "Enroll":
				next.On(method, mock.Anything, mock.Anything, "dms1").Run(authenticateAndBind).Return(cert, nil)
				_, err = svc.Enroll(context.Background(), &x509.CertificateRequest{}, "dms1")
			case "Reenroll":
				next.On(method, mock.Anything, mock.Anything, "dms1").Run(authenticateAndBind).Return(cert, nil)
				_, err = svc.Reenroll(context.Background(), &x509.CertificateRequest{}, "dms1")
			case "ServerKeyGen":
				next.On(method, mock.Anything, mock.Anything, "dms1").Run(authenticateAndBind).Return(cert, "key", nil)
				_, _, err = svc.ServerKeyGen(context.Background(), &x509.CertificateRequest{}, "dms1")
			}
			require.NoError(t, err)
			require.Equal(t, []string{"x509:boot-01/1a-2b"}, audits["audit.dms.bind-device-id"])
		})
	}
}

// Outside EST, BindIdentityToDevice is authorized by Authz: a client
// certificate in the context must not replace the principals Authz matched.
func TestBindIdentityAuditKeepsTheAuthzPrincipalsOutsideEST(t *testing.T) {
	ctx := context.WithValue(context.Background(), core.LamassuContextKeyMatchedPrincipals, []string{"alice"})
	ctx = context.WithValue(ctx, core.LamassuContextKeyAuthCredentialStruct, &x509.Certificate{SerialNumber: big.NewInt(1)})
	c := &captureAudit{}
	next := &svcmock.MockDMSManagerService{}
	next.On("BindIdentityToDevice", mock.Anything, mock.Anything).Return(&models.BindIdentityToDeviceOutput{}, nil)
	svc := NewDmsAuditEventPublisher(*NewAuditPublisher(c))(next)

	_, err := svc.BindIdentityToDevice(ctx, services.BindIdentityToDeviceInput{DeviceID: "boot-01"})

	require.NoError(t, err)
	require.Equal(t, []string{"alice"}, c.body.Principals)
}

// A failed EST authentication is attributed to the client certificate the
// device presented, marked as unverified.
func TestESTAuditAttributesFailedAuthenticationToThePresentedCertificate(t *testing.T) {
	presented := &x509.Certificate{Subject: pkix.Name{CommonName: "boot-01"}, SerialNumber: big.NewInt(0x1a2b)}
	for _, test := range []struct {
		name string
		ctx  context.Context
		want []string
	}{
		{"presented certificate", context.WithValue(context.Background(), core.LamassuContextKeyAuthCredentialStruct, presented), []string{"x509-unverified:boot-01/" + bhelpers.SerialNumberToHexString(presented.SerialNumber)}},
		{"no certificate", context.Background(), []string{"unknown"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := &captureAudit{}
			next := &svcmock.MockDMSManagerService{}
			next.On("Enroll", mock.Anything, mock.Anything, "dms1").Return((*x509.Certificate)(nil), errors.New("untrusted bootstrap certificate"))
			svc := NewDmsAuditEventPublisher(*NewAuditPublisher(c))(next)

			_, err := svc.Enroll(test.ctx, &x509.CertificateRequest{}, "dms1")

			require.Error(t, err)
			require.Equal(t, test.want, c.body.Principals)
		})
	}
}
