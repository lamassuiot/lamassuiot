package services

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

type bindDMSRepo struct {
	storage.DMSRepo
}

func (bindDMSRepo) SelectExists(_ context.Context, id string) (bool, *models.DMS, error) {
	return true, &models.DMS{ID: id}, nil
}

func TestBindIdentityToDeviceRejectsUnconfirmedSlotUpdate(t *testing.T) {
	ctx := context.Background()
	cert := &models.Certificate{SerialNumber: "01", Subject: models.Subject{CommonName: "device-1"}}
	device := &models.Device{ID: "device-1", DMSOwner: "dms-1", Status: models.DeviceNoIdentity}
	decommissioned := *device
	decommissioned.Status = models.DeviceDecommissioned
	previousIdentity := *device
	previousIdentity.Status = models.DeviceActive
	previousIdentity.IdentitySlot = &models.Slot[string]{
		Status:  models.SlotActive,
		Secrets: map[int]string{0: "02"},
	}

	for _, tc := range []struct {
		name    string
		updated *models.Device
	}{
		{name: "decommissioned during binding", updated: &decommissioned},
		{name: "different serial still active", updated: &previousIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := &svcmock.MockCAService{}
			ca.On("GetCertificateBySerialNumber", ctx, coreservices.GetCertificatesBySerialNumberInput{
				SerialNumber: cert.SerialNumber,
			}).Return(cert, nil).Once()
			ca.On("UpdateCertificateMetadata", ctx, mock.Anything).Return(cert, nil).Once()

			devices := &svcmock.MockDeviceManagerService{}
			devices.On("GetDeviceByID", ctx, coreservices.GetDeviceByIDInput{ID: device.ID}).Return(device, nil).Once()
			devices.On("UpdateDeviceIdentitySlot", ctx, mock.Anything).Return(tc.updated, nil).Once()
			devices.On("CreateDeviceEvent", ctx, mock.Anything).Return(&models.DeviceEvent{}, nil).Maybe()

			dms := NewDMSManagerService(DMSManagerBuilder{
				Logger:        logrus.NewEntry(logrus.New()),
				DMSStorage:    bindDMSRepo{},
				CAClient:      ca,
				DevManagerCli: devices,
			})
			result, err := dms.BindIdentityToDevice(ctx, coreservices.BindIdentityToDeviceInput{
				DeviceID:                device.ID,
				CertificateSerialNumber: cert.SerialNumber,
				BindMode:                models.DeviceEventTypeProvisioned,
			})

			assert.Error(t, err)
			assert.Nil(t, result)
			devices.AssertExpectations(t)
			devices.AssertNotCalled(t, "CreateDeviceEvent", mock.Anything, mock.Anything)
		})
	}
}

type enrollRevokeDMSRepo struct {
	storage.DMSRepo
}

func (enrollRevokeDMSRepo) SelectExists(_ context.Context, id string) (bool, *models.DMS, error) {
	return true, &models.DMS{ID: id, Settings: models.DMSSettings{EnrollmentSettings: models.EnrollmentSettings{
		EnrollmentProtocol:          models.EST,
		EnrollmentCA:                "ca-1",
		RegistrationMode:            models.JITP,
		EnableReplaceableEnrollment: true,
		EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{AuthMode: models.ESTAuthModeNoAuth},
	}}}, nil
}

// enrollRevokeFixture enrolls a new device ("dev-1") that gets certificate "01". The Device Manager lookups that
// happen during Enroll are queued by each test, in call order:
//  1. Enroll looks the device up (not found, so JITP registers it),
//  2. BindIdentityToDevice looks it up,
//  3. the cleanup looks it up again, only when the bind failed.
type enrollRevokeFixture struct {
	ca      *svcmock.MockCAService
	devices *svcmock.MockDeviceManagerService
	svc     coreservices.DMSManagerService
	logs    *logrustest.Hook
	device  *models.Device
	cert    *models.Certificate
	// slotWithCert is the device as the Device Manager returns it once the slot holds the certificate.
	slotWithCert *models.Device
}

func newEnrollRevokeFixture(t *testing.T) *enrollRevokeFixture {
	t.Helper()

	x := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	cert := &models.Certificate{
		SerialNumber: "01",
		Subject:      models.Subject{CommonName: "dev-1"},
		Status:       models.StatusActive,
		Certificate:  (*models.X509Certificate)(x),
		ValidTo:      time.Now().Add(time.Hour),
	}
	device := &models.Device{ID: "dev-1", DMSOwner: "dms-1", Status: models.DeviceNoIdentity}
	slotWithCert := *device
	slotWithCert.Status = models.DeviceActive
	slotWithCert.IdentitySlot = &models.Slot[string]{Status: models.SlotActive, Secrets: map[int]string{0: cert.SerialNumber}}

	ca := &svcmock.MockCAService{}
	ca.On("GetCAByID", mock.Anything, mock.Anything).Return(&models.CACertificate{}, nil).Maybe()
	ca.On("GetIssuanceProfileByID", mock.Anything, mock.Anything).Return(&models.IssuanceProfile{}, nil).Maybe()
	ca.On("SignCertificate", mock.Anything, mock.Anything).Return(cert, nil).Once()
	ca.On("GetCertificateBySerialNumber", mock.Anything, mock.Anything).Return(cert, nil).Maybe()
	ca.On("UpdateCertificateMetadata", mock.Anything, mock.Anything).Return(cert, nil).Maybe()

	devices := &svcmock.MockDeviceManagerService{}
	devices.On("GetDeviceByID", mock.Anything, mock.Anything).Return((*models.Device)(nil), errs.ErrDeviceNotFound).Once()
	devices.On("CreateDevice", mock.Anything, mock.Anything).Return(device, nil).Once()
	devices.On("GetDeviceByID", mock.Anything, mock.Anything).Return(device, nil).Once()

	logger, hook := logrustest.NewNullLogger()
	svc := NewDMSManagerService(DMSManagerBuilder{
		Logger:        logrus.NewEntry(logger),
		DMSStorage:    enrollRevokeDMSRepo{},
		CAClient:      ca,
		DevManagerCli: devices,
	})

	return &enrollRevokeFixture{ca: ca, devices: devices, svc: svc, logs: hook, device: device, cert: cert, slotWithCert: &slotWithCert}
}

func (f *enrollRevokeFixture) enroll(ctx context.Context) (*x509.Certificate, error) {
	return f.svc.Enroll(ctx, &x509.CertificateRequest{Subject: pkix.Name{CommonName: f.device.ID}}, "dms-1")
}

// bindFailsBeforeSlot makes the bind fail without the Device Manager storing the certificate.
func (f *enrollRevokeFixture) bindFailsBeforeSlot(err error) {
	f.devices.On("UpdateDeviceIdentitySlot", mock.Anything, mock.Anything).Return((*models.Device)(nil), err).Once()
}

// bindFailsAfterSlot makes the bind fail once the Device Manager already stores the certificate in the slot.
func (f *enrollRevokeFixture) bindFailsAfterSlot(err error) {
	f.devices.On("UpdateDeviceIdentitySlot", mock.Anything, mock.Anything).Return(f.slotWithCert, nil).Once()
	f.devices.On("CreateDeviceEvent", mock.Anything, mock.Anything).Return((*models.DeviceEvent)(nil), err).Once()
}

func (f *enrollRevokeFixture) revocationInput() coreservices.UpdateCertificateStatusInput {
	return coreservices.UpdateCertificateStatusInput{
		SerialNumber:     f.cert.SerialNumber,
		NewStatus:        models.StatusRevoked,
		RevocationReason: ocsp.Unspecified,
	}
}

func (f *enrollRevokeFixture) revocations() int {
	n := 0
	for _, c := range f.ca.Calls {
		if c.Method == "UpdateCertificateStatus" {
			n++
		}
	}
	return n
}

// hasWarning reports whether a warning containing text was logged. Enroll already logs unrelated warnings (NoAuth, no
// CSR signature verification), so the message has to be matched.
func hasWarning(hook *logrustest.Hook, text string) bool {
	for _, e := range hook.AllEntries() {
		if e.Level == logrus.WarnLevel && strings.Contains(e.Message, text) {
			return true
		}
	}
	return false
}

// When the bind fails after the CA signed the certificate, Enroll revokes it unless the device may hold it.
func TestEnrollBindFailureCleanup(t *testing.T) {
	bindErr := errors.New("db down")

	t.Run("revokes a certificate that was never stored in the device", func(t *testing.T) {
		f := newEnrollRevokeFixture(t)
		f.bindFailsBeforeSlot(bindErr)
		f.devices.On("GetDeviceByID", mock.Anything, mock.Anything).Return(f.device, nil).Once()
		f.ca.On("UpdateCertificateStatus", mock.Anything, f.revocationInput()).Return(f.cert, nil).Once()

		crt, err := f.enroll(context.Background())

		assert.Nil(t, crt)
		assert.ErrorIs(t, err, bindErr, "the bind error must be the one returned")
		assert.Equal(t, 1, f.revocations())
	})

	t.Run("keeps a certificate the device slot already holds", func(t *testing.T) {
		f := newEnrollRevokeFixture(t)
		f.bindFailsAfterSlot(bindErr)
		f.devices.On("GetDeviceByID", mock.Anything, mock.Anything).Return(f.slotWithCert, nil).Once()

		crt, err := f.enroll(context.Background())

		assert.Nil(t, crt)
		assert.ErrorIs(t, err, bindErr)
		assert.Zero(t, f.revocations())
		assert.True(t, hasWarning(f.logs, "not revoking certificate 01"))
	})

	t.Run("keeps the certificate when the device cannot be read", func(t *testing.T) {
		f := newEnrollRevokeFixture(t)
		f.bindFailsBeforeSlot(bindErr)
		f.devices.On("GetDeviceByID", mock.Anything, mock.Anything).Return((*models.Device)(nil), errors.New("device manager down")).Once()

		crt, err := f.enroll(context.Background())

		assert.Nil(t, crt)
		assert.ErrorIs(t, err, bindErr)
		assert.Zero(t, f.revocations())
		assert.True(t, hasWarning(f.logs, "not revoking certificate 01"))
	})

	t.Run("returns the bind error when the revocation fails", func(t *testing.T) {
		f := newEnrollRevokeFixture(t)
		f.bindFailsBeforeSlot(bindErr)
		f.devices.On("GetDeviceByID", mock.Anything, mock.Anything).Return(f.device, nil).Once()
		f.ca.On("UpdateCertificateStatus", mock.Anything, mock.Anything).Return((*models.Certificate)(nil), errors.New("ca down")).Once()

		crt, err := f.enroll(context.Background())

		assert.Nil(t, crt)
		assert.ErrorIs(t, err, bindErr)
		assert.Equal(t, 1, f.revocations())
		assert.True(t, hasWarning(f.logs, "could not revoke certificate 01"))
	})

	t.Run("still revokes when the request context is cancelled", func(t *testing.T) {
		f := newEnrollRevokeFixture(t)
		f.bindFailsBeforeSlot(context.Canceled)
		var lookupErr, revokeErr error
		f.devices.On("GetDeviceByID", mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { lookupErr = args.Get(0).(context.Context).Err() }).
			Return(f.device, nil).Once()
		f.ca.On("UpdateCertificateStatus", mock.Anything, f.revocationInput()).
			Run(func(args mock.Arguments) { revokeErr = args.Get(0).(context.Context).Err() }).
			Return(f.cert, nil).Once()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		crt, err := f.enroll(ctx)

		assert.Nil(t, crt)
		assert.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 1, f.revocations(), "the certificate must be revoked")
		assert.NoError(t, lookupErr, "the device lookup must not use the cancelled context")
		assert.NoError(t, revokeErr, "the revocation must not use the cancelled context")
	})
}
