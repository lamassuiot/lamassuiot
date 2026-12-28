package services

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

const reenrollDeviceID = "dev-1"

type reenrollDMSRepo struct {
	storage.DMSRepo
	revokeOnReEnrollment bool
}

func (r reenrollDMSRepo) SelectExists(_ context.Context, id string) (bool, *models.DMS, error) {
	return true, &models.DMS{ID: id, Settings: models.DMSSettings{
		EnrollmentSettings: models.EnrollmentSettings{
			EnrollmentProtocol: models.EST,
			EnrollmentCA:       "ca-1",
		},
		ReEnrollmentSettings: models.ReEnrollmentSettings{
			ReEnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{AuthMode: models.ESTAuthModeNoAuth},
			RevokeOnReEnrollment:          r.revokeOnReEnrollment,
			ReEnrollmentDelta:             models.TimeDuration(24 * time.Hour),
		},
	}}, nil
}

// reenrollCA keeps the certificates in memory, so tests check the state a renewal leaves behind.
type reenrollCA struct {
	coreservices.CAService
	certs map[string]*models.Certificate
	// failDetach and failRevoke make the update of the certificate with that serial number fail.
	failDetach string
	failRevoke string
	// retireCtxErrs are the context errors seen by the updates of certificate "01".
	retireCtxErrs []error
}

func (c *reenrollCA) issue() *models.Certificate {
	n := len(c.certs) + 1
	validTo := time.Now().Add(time.Hour)
	crt := &models.Certificate{
		SerialNumber: fmt.Sprintf("%02d", n),
		Subject:      models.Subject{CommonName: reenrollDeviceID},
		Status:       models.StatusActive,
		Metadata:     map[string]any{},
		ValidTo:      validTo,
		Certificate: (*models.X509Certificate)(&x509.Certificate{
			SerialNumber: big.NewInt(int64(n)),
			Subject:      pkix.Name{CommonName: reenrollDeviceID},
			NotAfter:     validTo,
		}),
	}
	c.certs[crt.SerialNumber] = crt
	return crt
}

func (c *reenrollCA) GetCAByID(context.Context, coreservices.GetCAByIDInput) (*models.CACertificate, error) {
	return &models.CACertificate{}, nil
}

func (c *reenrollCA) GetIssuanceProfileByID(context.Context, coreservices.GetIssuanceProfileByIDInput) (*models.IssuanceProfile, error) {
	return &models.IssuanceProfile{}, nil
}

func (c *reenrollCA) SignCertificate(context.Context, coreservices.SignCertificateInput) (*models.Certificate, error) {
	crt := *c.issue()
	return &crt, nil
}

func (c *reenrollCA) GetCertificateBySerialNumber(_ context.Context, input coreservices.GetCertificatesBySerialNumberInput) (*models.Certificate, error) {
	crt := *c.certs[input.SerialNumber]
	return &crt, nil
}

func (c *reenrollCA) UpdateCertificateMetadata(ctx context.Context, input coreservices.UpdateCertificateMetadataInput) (*models.Certificate, error) {
	if input.SerialNumber == "01" {
		c.retireCtxErrs = append(c.retireCtxErrs, ctx.Err())
	}
	if input.SerialNumber == c.failDetach {
		return nil, errors.New("metadata update failed")
	}
	crt := c.certs[input.SerialNumber]
	metadata, err := chelpers.ApplyPatches[map[string]any](crt.Metadata, input.Patches)
	if err != nil {
		return nil, err
	}
	crt.Metadata = *metadata
	updated := *crt
	return &updated, nil
}

func (c *reenrollCA) UpdateCertificateStatus(ctx context.Context, input coreservices.UpdateCertificateStatusInput) (*models.Certificate, error) {
	if input.SerialNumber == "01" {
		c.retireCtxErrs = append(c.retireCtxErrs, ctx.Err())
	}
	if input.SerialNumber == c.failRevoke {
		return nil, errors.New("status update failed")
	}
	crt := c.certs[input.SerialNumber]
	crt.Status = input.NewStatus
	crt.RevocationReason = input.RevocationReason
	updated := *crt
	return &updated, nil
}

// reenrollDevices stores one device and, like the real client, returns a copy of it on every read.
type reenrollDevices struct {
	coreservices.DeviceManagerService
	slot models.Slot[string]
	// slotErr and eventErr make the slot update and the event creation fail.
	slotErr  error
	eventErr error
	// onEvent runs when the event is created, once the slot is stored.
	onEvent func()
}

func (d *reenrollDevices) device() *models.Device {
	slot := d.slot
	slot.Secrets = maps.Clone(d.slot.Secrets)
	return &models.Device{ID: reenrollDeviceID, DMSOwner: "dms-1", Status: models.DeviceActive, IdentitySlot: &slot}
}

func (d *reenrollDevices) GetDeviceByID(context.Context, coreservices.GetDeviceByIDInput) (*models.Device, error) {
	return d.device(), nil
}

func (d *reenrollDevices) UpdateDeviceIdentitySlot(_ context.Context, input coreservices.UpdateDeviceIdentitySlotInput) (*models.Device, error) {
	if d.slotErr != nil {
		return nil, d.slotErr
	}
	d.slot = input.Slot
	return d.device(), nil
}

func (d *reenrollDevices) CreateDeviceEvent(context.Context, coreservices.CreateDeviceEventInput) (*models.DeviceEvent, error) {
	if d.onEvent != nil {
		d.onEvent()
	}
	return &models.DeviceEvent{}, d.eventErr
}

type reenrollFixture struct {
	ca      *reenrollCA
	devices *reenrollDevices
	svc     coreservices.DMSManagerService
	logs    *logrustest.Hook
}

// newReenrollFixture has a device bound to certificate "01"; its next renewal issues "02".
func newReenrollFixture(t *testing.T, revokeOnReEnrollment bool) *reenrollFixture {
	t.Helper()

	ca := &reenrollCA{certs: map[string]*models.Certificate{}}
	current := ca.issue()
	current.Metadata[models.DMSAttachedToDeviceKey] = map[string]any{"device_id": reenrollDeviceID}
	current.Metadata[models.CAMetadataMonitoringExpirationDeltasKey] = []any{}
	devices := &reenrollDevices{slot: models.Slot[string]{
		Status:  models.SlotActive,
		Secrets: map[int]string{0: current.SerialNumber},
	}}

	logger, hook := logrustest.NewNullLogger()
	return &reenrollFixture{
		ca:      ca,
		devices: devices,
		logs:    hook,
		svc: NewDMSManagerService(DMSManagerBuilder{
			Logger:        logrus.NewEntry(logger),
			DMSStorage:    reenrollDMSRepo{revokeOnReEnrollment: revokeOnReEnrollment},
			CAClient:      ca,
			DevManagerCli: devices,
		}),
	}
}

func (f *reenrollFixture) reenroll() (*x509.Certificate, error) {
	return f.reenrollWithContext(context.Background())
}

func (f *reenrollFixture) reenrollWithContext(ctx context.Context) (*x509.Certificate, error) {
	return f.svc.Reenroll(ctx, &x509.CertificateRequest{Subject: pkix.Name{CommonName: reenrollDeviceID}}, "dms-1")
}

func (f *reenrollFixture) requireRenewedTo(t *testing.T, crt *x509.Certificate, err error, serialNumber string) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, crt)
	assert.Equal(t, f.ca.certs[serialNumber].Certificate.SerialNumber, crt.SerialNumber)
	assert.Equal(t, serialNumber, f.devices.slot.Secrets[f.devices.slot.ActiveVersion])
	assert.Equal(t, models.StatusActive, f.ca.certs[serialNumber].Status)
}

// A renewal that cannot bind the new certificate must leave the device with the identity it had.
func TestReenrollBindFailureKeepsCurrentIdentity(t *testing.T) {
	for _, revoke := range []bool{true, false} {
		t.Run(fmt.Sprintf("RevokeOnReEnrollment=%t", revoke), func(t *testing.T) {
			f := newReenrollFixture(t, revoke)
			f.devices.slotErr = errors.New("db down")

			crt, err := f.reenroll()

			assert.Nil(t, crt)
			require.ErrorIs(t, err, f.devices.slotErr)
			assert.Equal(t, models.StatusActive, f.ca.certs["01"].Status, "the current certificate must stay active")
			assert.Contains(t, f.ca.certs["01"].Metadata, models.DMSAttachedToDeviceKey)
			assert.Contains(t, f.ca.certs["01"].Metadata, models.CAMetadataMonitoringExpirationDeltasKey)
			assert.Equal(t, models.StatusRevoked, f.ca.certs["02"].Status, "the unbound certificate must be revoked")

			f.devices.slotErr = nil
			crt, err = f.reenroll()
			f.requireRenewedTo(t, crt, err, "03")
		})
	}
}

// Once the new certificate is bound the device must receive it, even if the superseded one cannot be retired.
func TestReenrollReturnsBoundCertificateWhenRetiringThePreviousFails(t *testing.T) {
	t.Run("revocation fails", func(t *testing.T) {
		f := newReenrollFixture(t, true)
		f.ca.failRevoke = "01"

		crt, err := f.reenroll()

		f.requireRenewedTo(t, crt, err, "02")
		assert.True(t, hasWarning(f.logs, "could not revoke superseded certificate 01"))
	})

	t.Run("metadata update fails", func(t *testing.T) {
		f := newReenrollFixture(t, true)
		f.ca.failDetach = "01"

		crt, err := f.reenroll()

		f.requireRenewedTo(t, crt, err, "02")
		assert.True(t, hasWarning(f.logs, "could not update superseded certificate metadata 01"))
		assert.Equal(t, models.StatusRevoked, f.ca.certs["01"].Status, "it must still be revoked")
		assert.EqualValues(t, ocsp.Superseded, f.ca.certs["01"].RevocationReason)
	})
}

// The device event is history only: the identity slot already holds the certificate when it is created.
func TestReenrollSucceedsWhenDeviceEventFails(t *testing.T) {
	f := newReenrollFixture(t, true)
	f.devices.eventErr = errors.New("events down")

	crt, err := f.reenroll()

	f.requireRenewedTo(t, crt, err, "02")
	assert.Equal(t, models.StatusRevoked, f.ca.certs["01"].Status)
	assert.True(t, hasWarning(f.logs, "could not create device event"))
}

// A client that disconnects once the new certificate is bound must not keep the superseded one valid.
func TestReenrollRetiresSupersededCertificateWhenRequestIsCancelled(t *testing.T) {
	f := newReenrollFixture(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.devices.onEvent = cancel

	_, err := f.reenrollWithContext(ctx)

	require.NoError(t, err)
	require.Error(t, ctx.Err())
	assert.Equal(t, []error{nil, nil}, f.ca.retireCtxErrs, "neither update may use the cancelled context")
	assert.Equal(t, models.StatusRevoked, f.ca.certs["01"].Status)
}
