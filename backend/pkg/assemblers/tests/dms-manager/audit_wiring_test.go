package dmsmanager

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"testing"
	"time"
	"uuid"

	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/cloudevents/sdk-go/v2/event"
	"github.com/globalsign/est"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/eventbus"
	bhelpers "github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	audit "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestAssembledDMSPublishesAuditWithPrincipal(t *testing.T) {
	svc, servers, err := StartDMSManagerServiceTestServer(t)
	require.NoError(t, err)
	sub, err := eventbus.NewEventBusSubscriber(servers.EventBus.Config, uuid.NewV7().String(), logrus.NewEntry(logrus.New()))
	require.NoError(t, err)
	defer sub.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	messages, err := sub.Subscribe(ctx, "audit.dms.delete")
	require.NoError(t, err)
	ctx = context.WithValue(ctx, core.LamassuContextKeyMatchedPrincipals, []string{"test-user"})
	require.Error(t, svc.Service.DeleteDMS(ctx, services.DeleteDMSInput{ID: "missing-" + uuid.NewV7().String()}))
	select {
	case msg := <-messages:
		require.NotNil(t, msg)
		defer msg.Ack()
		event, err := helpers.ParseCloudEvent(msg.Payload)
		require.NoError(t, err)
		var body audit.AuditBody
		require.NoError(t, event.DataAs(&body))
		require.Equal(t, []string{"test-user"}, body.Principals)
		require.Equal(t, audit.OutcomeFailure, body.Outcome)
	case <-ctx.Done():
		t.Fatal("assembled DMS did not publish an audit event")
	}
}

// A request that bypasses authorization with admin-mode is still attributed in
// the audit record, never left as "unknown".
func TestAssembledDMSAuditsAdminModeRequestsAsSystemPrincipal(t *testing.T) {
	svc, servers, err := StartDMSManagerServiceTestServer(t)
	require.NoError(t, err)
	sub, err := eventbus.NewEventBusSubscriber(servers.EventBus.Config, uuid.NewV7().String(), logrus.NewEntry(logrus.New()))
	require.NoError(t, err)
	defer sub.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	messages, err := sub.Subscribe(ctx, "audit.dms.delete")
	require.NoError(t, err)
	require.Error(t, svc.HttpDeviceManagerSDK.DeleteDMS(ctx, services.DeleteDMSInput{ID: "missing-" + uuid.NewV7().String()}))
	select {
	case msg := <-messages:
		require.NotNil(t, msg)
		defer msg.Ack()
		event, err := helpers.ParseCloudEvent(msg.Payload)
		require.NoError(t, err)
		var body audit.AuditBody
		require.NoError(t, event.DataAs(&body))
		require.Equal(t, []string{"system:admin-mode"}, body.Principals)
		require.Equal(t, audit.OutcomeFailure, body.Outcome)
	case <-ctx.Done():
		t.Fatal("assembled DMS did not publish an audit event")
	}
}

type estAuditFixture struct {
	t           *testing.T
	dmsMgr      *tests.DMSManagerTestServer
	servers     *tests.TestServer
	bootstrapCA *models.CACertificate
	otherCA     *models.CACertificate
	enrollCA    *models.CACertificate
	bootCrt     *models.Certificate
	bootKey     any
}

func newESTAuditFixture(t *testing.T) *estAuditFixture {
	dmsMgr, servers, err := StartDMSManagerServiceTestServer(t)
	require.NoError(t, err)
	ctx := context.Background()
	createCA := func(name string) *models.CACertificate {
		profile, err := servers.CA.Service.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{
			Profile: models.IssuanceProfile{Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}},
		})
		require.NoError(t, err)
		ca, err := servers.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 256},
			Subject:      models.Subject{CommonName: name},
			CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)},
			ProfileID:    profile.ID,
			Metadata:     map[string]any{},
		})
		require.NoError(t, err)
		return ca
	}
	f := &estAuditFixture{t: t, dmsMgr: dmsMgr, servers: servers}
	f.bootstrapCA, f.otherCA, f.enrollCA = createCA("boot"), createCA("other"), createCA("enroll")

	bootKey, err := helpers.GenerateECDSAKey(elliptic.P256())
	require.NoError(t, err)
	bootCSR, err := helpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
	require.NoError(t, err)
	f.bootCrt, err = servers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
		CAID:              f.bootstrapCA.ID,
		CertRequest:       (*models.X509CertificateRequest)(bootCSR),
		IssuanceProfileID: f.bootstrapCA.ProfileID,
	})
	require.NoError(t, err)
	f.bootKey = bootKey
	return f
}

func (f *estAuditFixture) createDMS(validationCA string) *models.DMS {
	dms, err := f.dmsMgr.Service.CreateDMS(context.Background(), services.CreateDMSInput{
		ID:   uuid.NewV7().String(),
		Name: "audit-est",
		Settings: models.DMSSettings{
			EnrollmentSettings: models.EnrollmentSettings{
				EnrollmentProtocol: models.EST,
				EnrollmentCA:       f.enrollCA.ID,
				EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
					AuthMode:        models.ESTAuthModeClientCertificate,
					AuthOptionsMTLS: models.AuthOptionsClientCertificate{ChainLevelValidation: -1, ValidationCAs: []string{validationCA}},
				},
				DeviceProvisionProfile: models.DeviceProvisionProfile{Icon: "BiSolidCreditCardFront", IconColor: "#25ee32-#222222", Metadata: map[string]any{}},
				RegistrationMode:       models.JITP,
				VerifyCSRSignature:     true,
			},
		},
	})
	require.NoError(f.t, err)
	return dms
}

// enroll runs an EST enrollment over HTTP authenticated with the bootstrap certificate.
func (f *estAuditFixture) enroll(dmsID string) error {
	estCli := est.Client{
		Host:                  fmt.Sprintf("localhost:%d", f.dmsMgr.Port),
		AdditionalPathSegment: dmsID,
		Certificates:          []*x509.Certificate{(*x509.Certificate)(f.bootCrt.Certificate)},
		PrivateKey:            f.bootKey,
		InsecureSkipVerify:    true,
	}
	deviceKey, err := helpers.GenerateECDSAKey(elliptic.P256())
	require.NoError(f.t, err)
	deviceCSR, err := helpers.GenerateCertificateRequest(models.Subject{CommonName: "audit-device-" + uuid.NewV7().String()}, deviceKey)
	require.NoError(f.t, err)
	_, err = estCli.Enroll(context.Background(), deviceCSR)
	return err
}

func (f *estAuditFixture) subscribe(ctx context.Context, topic string) <-chan *message.Message {
	sub, err := eventbus.NewEventBusSubscriber(f.servers.EventBus.Config, uuid.NewV7().String(), logrus.NewEntry(logrus.New()))
	require.NoError(f.t, err)
	f.t.Cleanup(func() { sub.Close() })
	messages, err := sub.Subscribe(ctx, topic)
	require.NoError(f.t, err)
	return messages
}

func receiveAudit(t *testing.T, ctx context.Context, messages <-chan *message.Message) (*event.Event, audit.AuditBody) {
	select {
	case msg := <-messages:
		require.NotNil(t, msg)
		msg.Ack()
		ev, err := helpers.ParseCloudEvent(msg.Payload)
		require.NoError(t, err)
		var body audit.AuditBody
		require.NoError(t, ev.DataAs(&body))
		return ev, body
	case <-ctx.Done():
		t.Fatal("no audit event received")
		return nil, audit.AuditBody{}
	}
}

// EST bypasses Authz: an enrollment over HTTP is attributed to the bootstrap
// certificate the DMS validated, identified by CN and serial number. A rejected
// bootstrap certificate is still recorded, marked as unverified.
func TestAssembledDMSAuditsESTEnrollAsBootstrapCertificate(t *testing.T) {
	f := newESTAuditFixture(t)
	bootIdentity := "boot-cert/" + bhelpers.SerialNumberToHexString(f.bootCrt.Certificate.SerialNumber)

	for _, test := range []struct {
		name         string
		validationCA string
		outcome      string
		want         string
	}{
		{name: "trusted", validationCA: f.bootstrapCA.ID, outcome: audit.OutcomeSuccess, want: "x509:" + bootIdentity},
		{name: "untrusted", validationCA: f.otherCA.ID, outcome: audit.OutcomeFailure, want: "x509-unverified:" + bootIdentity},
	} {
		t.Run(test.name, func(t *testing.T) {
			dms := f.createDMS(test.validationCA)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			messages := f.subscribe(ctx, "audit.dms.enroll")

			err := f.enroll(dms.ID)
			if test.name == "trusted" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}

			_, body := receiveAudit(t, ctx, messages)
			require.Equal(t, []string{test.want}, body.Principals)
			require.Equal(t, test.outcome, body.Outcome)
		})
	}
}

// The enrollment binds the issued certificate to the device through the
// audited service: that record is attributed to the bootstrap certificate too.
func TestAssembledDMSAuditsESTBindingAsBootstrapCertificate(t *testing.T) {
	f := newESTAuditFixture(t)
	dms := f.createDMS(f.bootstrapCA.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	messages := f.subscribe(ctx, "audit.dms.bind-device-id")

	require.NoError(t, f.enroll(dms.ID))

	_, body := receiveAudit(t, ctx, messages)
	require.Equal(t, []string{"x509:boot-cert/" + bhelpers.SerialNumberToHexString(f.bootCrt.Certificate.SerialNumber)}, body.Principals)
}

// Services do not forward the initiating principal to each other: each audit
// record names its direct caller. The operation is reconstructed by trace ID,
// which must therefore reach the audit records of every service involved.
func TestAssembledDMSEnrollSharesTraceIDWithCASigningAudit(t *testing.T) {
	f := newESTAuditFixture(t)
	dms := f.createDMS(f.bootstrapCA.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	enrollAudits := f.subscribe(ctx, "audit.dms.enroll")
	signAudits := f.subscribe(ctx, "audit.ca.sign.certificate")

	require.NoError(t, f.enroll(dms.ID))

	enrollEvent, enrollBody := receiveAudit(t, ctx, enrollAudits)
	signEvent, signBody := receiveAudit(t, ctx, signAudits)
	traceID, _ := enrollEvent.Extensions()["traceid"].(string)
	require.NotEmpty(t, traceID)
	require.Equal(t, traceID, signEvent.Extensions()["traceid"])
	require.Equal(t, []string{"x509:boot-cert/" + bhelpers.SerialNumberToHexString(f.bootCrt.Certificate.SerialNumber)}, enrollBody.Principals)
	require.Equal(t, []string{"system:admin-mode"}, signBody.Principals)
}
