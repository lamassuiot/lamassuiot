package services

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// slotDevicesRepo stores one device with the rules of the Postgres repository: each write touches its own columns, and
// a decommissioned device rejects status and slot writes. It has no generic Update, so a full-row write panics.
type slotDevicesRepo struct {
	storage.DeviceManagerRepo
	device    models.Device
	updateErr error
	// staleRead, when set, is the status reads return: a read from before a concurrent change of the stored device.
	staleRead models.DeviceStatus
}

func (repo *slotDevicesRepo) SelectExists(context.Context, string) (bool, *models.Device, error) {
	device := repo.device
	if repo.staleRead != "" {
		device.Status = repo.staleRead
	}
	return true, &device, nil
}

func (repo *slotDevicesRepo) unlessDecommissioned(write func()) (*models.Device, error) {
	if repo.updateErr != nil {
		return nil, repo.updateErr
	}
	if repo.device.Status == models.DeviceDecommissioned {
		return nil, errs.ErrDeviceInvalidStatus
	}
	write()
	device := repo.device
	return &device, nil
}

func (repo *slotDevicesRepo) UpdateStatus(_ context.Context, _ string, status models.DeviceStatus, slot *models.Slot[string]) (*models.Device, error) {
	return repo.unlessDecommissioned(func() {
		repo.device.Status = status
		if slot != nil {
			stored := *slot
			repo.device.IdentitySlot = &stored
		}
	})
}

func (repo *slotDevicesRepo) UpdateIdentitySlot(_ context.Context, _ string, slot *models.Slot[string]) (*models.Device, error) {
	return repo.unlessDecommissioned(func() {
		stored := *slot
		repo.device.IdentitySlot = &stored
	})
}

func (repo *slotDevicesRepo) UpdateMetadata(_ context.Context, _ string, metadata map[string]any) (*models.Device, error) {
	if repo.updateErr != nil {
		return nil, repo.updateErr
	}
	repo.device.Metadata = metadata
	device := repo.device
	return &device, nil
}

func (repo *slotDevicesRepo) DeviceEvents() storage.DeviceEventsRepo { return slotEventsRepo{} }

type slotEventsRepo struct{ storage.DeviceEventsRepo }

func (slotEventsRepo) Insert(_ context.Context, event *models.DeviceEventRecord) (*models.DeviceEventRecord, error) {
	return event, nil
}

// slotCA holds the identity certificate of the device and records its status updates, with the status the stored
// device had when each update arrived.
type slotCA struct {
	coreservices.CAService
	cert models.Certificate
	// older holds the certificates of the older versions of the slot, by serial number.
	older            map[string]*models.Certificate
	updates          []coreservices.UpdateCertificateStatusInput
	repo             *slotDevicesRepo
	statusesAtUpdate []models.DeviceStatus
	// getErr and updateErr make the CA fail to read or to update any certificate; failUpdates, to update the
	// certificates it names.
	getErr, updateErr error
	failUpdates       map[string]error
}

func (ca *slotCA) certificate(serialNumber string) (*models.Certificate, error) {
	if serialNumber == ca.cert.SerialNumber {
		return &ca.cert, nil
	}
	if crt, ok := ca.older[serialNumber]; ok {
		return crt, nil
	}
	return nil, errs.ErrCertificateNotFound
}

func (ca *slotCA) GetCertificateBySerialNumber(_ context.Context, input coreservices.GetCertificatesBySerialNumberInput) (*models.Certificate, error) {
	if ca.getErr != nil {
		return nil, ca.getErr
	}
	crt, err := ca.certificate(input.SerialNumber)
	if err != nil {
		return nil, err
	}
	stored := *crt
	return &stored, nil
}

func (ca *slotCA) UpdateCertificateStatus(_ context.Context, input coreservices.UpdateCertificateStatusInput) (*models.Certificate, error) {
	if ca.updateErr != nil {
		return nil, ca.updateErr
	}
	if err := ca.failUpdates[input.SerialNumber]; err != nil {
		return nil, err
	}
	crt, err := ca.certificate(input.SerialNumber)
	if err != nil {
		return nil, err
	}
	ca.updates = append(ca.updates, input)
	if ca.repo != nil {
		ca.statusesAtUpdate = append(ca.statusesAtUpdate, ca.repo.device.Status)
	}
	crt.Status = input.NewStatus
	crt.RevocationReason = input.RevocationReason
	delete(crt.Metadata, models.CAMetadataSuspendedByCascadeKey)
	stored := *crt
	return &stored, nil
}

// newSlotFixture holds the device "dev-1", whose identity certificate "sn-1" a CA hold put on hold. slotStatus is the
// status of its identity slot.
func newSlotFixture(t *testing.T, slotStatus models.SlotStatus) (*DeviceManagerServiceBackend, *slotCA) {
	t.Helper()
	previous := deviceValidate
	deviceValidate = validator.New()
	t.Cleanup(func() { deviceValidate = previous })

	ca := &slotCA{cert: models.Certificate{
		SerialNumber: "sn-1", Status: models.StatusRevoked, RevocationReason: ocsp.CertificateHold,
		Subject:  models.Subject{CommonName: "dev-1"},
		Metadata: map[string]any{models.CAMetadataSuspendedByCascadeKey: "ca-1"},
	}}
	repo := &slotDevicesRepo{device: models.Device{
		ID: "dev-1", Status: models.DeviceActive,
		IdentitySlot: &models.Slot[string]{Status: slotStatus, ActiveVersion: 0, Secrets: map[int]string{0: "sn-1"}},
	}}
	ca.repo = repo
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	svc := &DeviceManagerServiceBackend{devicesStorage: repo, caClient: ca, logger: logrus.NewEntry(logger)}
	svc.service = svc
	return svc, ca
}

func activeDeviceCertificate(sn string) models.Certificate {
	return models.Certificate{SerialNumber: sn, Status: models.StatusActive, Subject: models.Subject{CommonName: "dev-1"}}
}

func revokedSlot() models.Slot[string] {
	return models.Slot[string]{Status: models.SlotRevoke, ActiveVersion: 0, Secrets: map[int]string{0: "sn-1"}}
}

// An operator that revokes a device whose certificate is on hold revokes it for good: the hold of its CA must not
// release it. Revoking the certificate removes the mark that the release looks for.
func TestRevokingTheSlotOfAHeldCertificateRevokesItForGood(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotRevoke)

	_, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{ID: "dev-1", Slot: revokedSlot()})
	require.NoError(t, err)

	require.Len(t, ca.updates, 1)
	require.Equal(t, models.StatusRevoked, ca.cert.Status)
	require.Equal(t, models.RevocationReason(ocsp.Unspecified), ca.cert.RevocationReason)
	require.NotContains(t, ca.cert.Metadata, models.CAMetadataSuspendedByCascadeKey)
}

// The operator may revoke before the event of the hold reaches the device manager: the slot still reads active.
func TestRevokingTheSlotBeforeTheHoldEventRevokesItForGood(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotActive)

	_, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{ID: "dev-1", Slot: revokedSlot()})
	require.NoError(t, err)

	require.Equal(t, models.RevocationReason(ocsp.Unspecified), ca.cert.RevocationReason)
	require.NotContains(t, ca.cert.Metadata, models.CAMetadataSuspendedByCascadeKey)
}

// A sync with the certificate (the event of the hold itself): the hold and its mark stay as the cascade left them.
func TestSyncingTheSlotWithAHeldCertificateKeepsTheHold(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotActive)

	_, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{
		ID: "dev-1", Slot: revokedSlot(), SyncCertificateStatus: true,
	})
	require.NoError(t, err)

	require.Empty(t, ca.updates)
	require.Equal(t, models.RevocationReason(ocsp.CertificateHold), ca.cert.RevocationReason)
	require.Equal(t, "ca-1", ca.cert.Metadata[models.CAMetadataSuspendedByCascadeKey])
}

// A decommissioned device is retired for good: writing its identity slot must fail instead of reporting a success
// that stored nothing, so that no caller binds a new certificate to it.
func TestUpdatingTheSlotOfADecommissionedDeviceIsRejected(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotRevoke)
	repo := svc.devicesStorage.(*slotDevicesRepo)
	repo.device.Status = models.DeviceDecommissioned

	dev, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{ID: "dev-1", Slot: revokedSlot()})
	require.ErrorIs(t, err, errs.ErrDeviceInvalidStatus)
	require.Nil(t, dev)

	require.Empty(t, ca.updates)
	require.Equal(t, models.DeviceDecommissioned, repo.device.Status)
}

func decommission(t *testing.T, svc *DeviceManagerServiceBackend) {
	t.Helper()
	_, err := svc.UpdateDeviceStatus(context.Background(), coreservices.UpdateDeviceStatusInput{ID: "dev-1", NewStatus: models.DeviceDecommissioned})
	require.NoError(t, err)
	require.Equal(t, models.DeviceDecommissioned, svc.devicesStorage.(*slotDevicesRepo).device.Status)
}

// A revoked slot can hide a certificate on hold. Decommissioning must revoke it for good: otherwise releasing the CA
// that put it on hold reactivates the certificate of a device that is retired.
func TestDecommissioningADeviceWhoseCertificateIsOnHoldRevokesItForGood(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotRevoke)

	decommission(t, svc)

	require.Len(t, ca.updates, 1)
	require.Equal(t, "sn-1", ca.updates[0].SerialNumber)
	require.Equal(t, models.StatusRevoked, ca.cert.Status)
	require.Equal(t, models.RevocationReason(ocsp.CessationOfOperation), ca.cert.RevocationReason)
	require.NotContains(t, ca.cert.Metadata, models.CAMetadataSuspendedByCascadeKey)
	// The certificate is revoked before the decommission is stored, so a revocation that fails changes nothing. The
	// storage keeps the device handler, reacting to the revocation, from overwriting the decommission.
	require.Equal(t, []models.DeviceStatus{models.DeviceActive}, ca.statusesAtUpdate)
}

// The slot may still read revoked while its certificate is already active again (the release of a hold whose event
// has not reached the device yet). Decommissioning revokes that certificate too.
func TestDecommissioningADeviceWithARevokedSlotButAnActiveCertificateRevokesIt(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotRevoke)
	ca.cert = activeDeviceCertificate("sn-1")

	decommission(t, svc)

	require.Len(t, ca.updates, 1)
	require.Equal(t, "sn-1", ca.updates[0].SerialNumber)
	require.Equal(t, models.StatusRevoked, ca.cert.Status)
	require.Equal(t, models.RevocationReason(ocsp.CessationOfOperation), ca.cert.RevocationReason)
	require.Equal(t, []models.DeviceStatus{models.DeviceActive}, ca.statusesAtUpdate)
}

// A decommission whose certificate cannot be revoked fails and stores nothing: the device stays as it was, with its
// certificate, and the caller can retry. No device is left decommissioned with a valid certificate.
func TestDecommissionThatCannotRevokeStoresNothing(t *testing.T) {
	caDown := errors.New("CA unavailable")
	tests := []struct {
		name       string
		slotStatus models.SlotStatus
		setup      func(ca *slotCA)
	}{
		{name: "CannotReadHeldCertificate", slotStatus: models.SlotRevoke, setup: func(ca *slotCA) { ca.getErr = caDown }},
		{name: "CannotRevokeHeldCertificate", slotStatus: models.SlotRevoke, setup: func(ca *slotCA) { ca.updateErr = caDown }},
		{name: "CannotRevokeActiveCertificate", slotStatus: models.SlotActive, setup: func(ca *slotCA) {
			ca.cert = activeDeviceCertificate("sn-1")
			ca.updateErr = caDown
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc, ca := newSlotFixture(t, tc.slotStatus)
			tc.setup(ca)
			repo := svc.devicesStorage.(*slotDevicesRepo)

			_, err := svc.UpdateDeviceStatus(context.Background(), coreservices.UpdateDeviceStatusInput{ID: "dev-1", NewStatus: models.DeviceDecommissioned})
			require.ErrorIs(t, err, caDown)

			require.Equal(t, models.DeviceActive, repo.device.Status)
			require.Equal(t, tc.slotStatus, repo.device.IdentitySlot.Status)
		})
	}
}

// When the certificate was revoked but the decommission could not be stored, the decommission fails, and retrying it
// stores it without revoking again.
func TestRetryingADecommissionThatCouldNotBeStoredCompletesIt(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotActive)
	ca.cert = activeDeviceCertificate("sn-1")
	repo := svc.devicesStorage.(*slotDevicesRepo)
	repo.updateErr = errors.New("database unavailable")

	_, err := svc.UpdateDeviceStatus(context.Background(), coreservices.UpdateDeviceStatusInput{ID: "dev-1", NewStatus: models.DeviceDecommissioned})
	require.ErrorIs(t, err, repo.updateErr)
	require.Len(t, ca.updates, 1)

	repo.updateErr = nil
	decommission(t, svc)
	require.Len(t, ca.updates, 1)
	require.Equal(t, models.SlotRevoke, repo.device.IdentitySlot.Status)
}

// A writer that read the device before a concurrent decommission cannot overwrite it: its slot write is rejected.
func TestSlotWriteAfterAConcurrentDecommissionIsRejected(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotActive)
	ca.cert = activeDeviceCertificate("sn-1")
	repo := svc.devicesStorage.(*slotDevicesRepo)
	repo.device.Status = models.DeviceDecommissioned
	repo.staleRead = models.DeviceActive

	_, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{
		ID: "dev-1", Slot: models.Slot[string]{Status: models.SlotRenewalWindow, Secrets: map[int]string{0: "sn-1"}},
	})
	require.ErrorIs(t, err, errs.ErrDeviceInvalidStatus)
	require.Equal(t, models.DeviceDecommissioned, repo.device.Status)
	require.Equal(t, models.SlotActive, repo.device.IdentitySlot.Status)
}

// A metadata edit that read the device before a concurrent decommission does not bring the device back.
func TestMetadataUpdateKeepsAConcurrentDecommission(t *testing.T) {
	svc, _ := newSlotFixture(t, models.SlotRevoke)
	repo := svc.devicesStorage.(*slotDevicesRepo)
	repo.device.Status = models.DeviceDecommissioned
	repo.device.Metadata = map[string]any{}
	repo.staleRead = models.DeviceActive

	_, err := svc.UpdateDeviceMetadata(context.Background(), coreservices.UpdateDeviceMetadataInput{
		ID: "dev-1", Patches: chelpers.NewPatchBuilder().Add(chelpers.JSONPointerBuilder("env"), "retired").Build(),
	})
	require.NoError(t, err)
	require.Equal(t, models.DeviceDecommissioned, repo.device.Status)
	require.Equal(t, "retired", repo.device.Metadata["env"])
}

// A certificate already revoked for good stays as it is: the CA could not change it anyway.
func TestDecommissioningADeviceWhoseCertificateIsRevokedForGoodLeavesIt(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotRevoke)
	ca.cert.RevocationReason = ocsp.KeyCompromise

	decommission(t, svc)

	require.Empty(t, ca.updates)
	require.Equal(t, models.RevocationReason(ocsp.KeyCompromise), ca.cert.RevocationReason)
}

// olderVersionsFixture is a device whose slot keeps, besides its active certificate "sn-4" (active), older versions:
// one still active (a DMS that does not revoke on re-enrollment), one on hold by the cascade of its CA, one superseded
// and one expired.
func olderVersionsFixture(t *testing.T, slotStatus models.SlotStatus) (*DeviceManagerServiceBackend, *slotCA) {
	t.Helper()
	svc, ca := newSlotFixture(t, slotStatus)
	ca.cert = activeDeviceCertificate("sn-4")
	ca.older = map[string]*models.Certificate{
		"sn-0": {SerialNumber: "sn-0", Status: models.StatusActive, Subject: models.Subject{CommonName: "dev-1"}},
		"sn-1": {SerialNumber: "sn-1", Status: models.StatusRevoked, RevocationReason: ocsp.CertificateHold,
			Subject:  models.Subject{CommonName: "legacy-cn"},
			Metadata: map[string]any{models.CAMetadataSuspendedByCascadeKey: "ca-1", models.DMSAttachedToDeviceKey: map[string]any{"device_id": "dev-1"}}},
		"sn-2": {SerialNumber: "sn-2", Status: models.StatusRevoked, RevocationReason: ocsp.Superseded, Metadata: map[string]any{}},
		"sn-3": {SerialNumber: "sn-3", Status: models.StatusExpired, Metadata: map[string]any{}},
	}
	repo := svc.devicesStorage.(*slotDevicesRepo)
	repo.device.IdentitySlot = &models.Slot[string]{Status: slotStatus, ActiveVersion: 4, Secrets: map[int]string{
		0: "sn-0", 1: "sn-1", 2: "sn-2", 3: "sn-3", 4: "sn-4",
	}}
	return svc, ca
}

func revokedSerials(ca *slotCA) []string {
	var serials []string
	for _, update := range ca.updates {
		serials = append(serials, update.SerialNumber)
	}
	return serials
}

// A decommissioned device keeps no valid certificate: every version of its slot that is active, or on hold (which a
// release would reactivate), is revoked for good. Versions revoked for good or expired are left as they are.
func TestDecommissionRevokesEveryActiveOrHeldVersion(t *testing.T) {
	svc, ca := olderVersionsFixture(t, models.SlotActive)

	decommission(t, svc)

	require.ElementsMatch(t, []string{"sn-0", "sn-1", "sn-4"}, revokedSerials(ca))
	for _, update := range ca.updates {
		require.Equal(t, models.RevocationReason(ocsp.CessationOfOperation), update.RevocationReason)
	}
	require.NotContains(t, ca.older["sn-1"].Metadata, models.CAMetadataSuspendedByCascadeKey)
	require.Equal(t, models.RevocationReason(ocsp.Superseded), ca.older["sn-2"].RevocationReason)
	require.Equal(t, models.StatusExpired, ca.older["sn-3"].Status)
}

// The status of the slot does not decide what is revoked: the CA does. A slot that reads expired can still hold active
// certificates.
func TestDecommissionOfAnExpiredSlotRevokesItsActiveCertificates(t *testing.T) {
	svc, ca := olderVersionsFixture(t, models.SlotExpired)

	decommission(t, svc)

	require.ElementsMatch(t, []string{"sn-0", "sn-1", "sn-4"}, revokedSerials(ca))
}

// A version that cannot be revoked makes the decommission fail and store nothing. The retry revokes what is left,
// without revoking again what the first attempt revoked.
func TestDecommissionThatCannotRevokeAnOlderVersionStoresNothing(t *testing.T) {
	svc, ca := olderVersionsFixture(t, models.SlotActive)
	repo := svc.devicesStorage.(*slotDevicesRepo)
	caDown := errors.New("CA unavailable")
	ca.failUpdates = map[string]error{"sn-1": caDown}

	_, err := svc.UpdateDeviceStatus(context.Background(), coreservices.UpdateDeviceStatusInput{ID: "dev-1", NewStatus: models.DeviceDecommissioned})
	require.ErrorIs(t, err, caDown)
	require.Equal(t, models.DeviceActive, repo.device.Status)
	firstAttempt := revokedSerials(ca)

	ca.failUpdates = nil
	decommission(t, svc)
	require.ElementsMatch(t, []string{"sn-0", "sn-1", "sn-4"}, revokedSerials(ca))
	require.Len(t, revokedSerials(ca), 3, "the retry revoked again what the first attempt revoked: %v", firstAttempt)
}

// Decommissioning a device revokes what it would leave valid. A certificate that the device does not verifiably own
// (no attached-to metadata and a different CN, an attachment naming another device, a CA certificate or a malformed
// attachment) could belong to another device, and revoking it would break that device. Instead the decommission fails
// and stores nothing: the certificate keeps its status, an on-hold one keeps the mark its CA release looks for, and
// the operator fixes the ownership metadata and retries. The migration protecting already-decommissioned devices
// aborts on the same ambiguous certificates.
func TestDecommissionRejectsCertificatesItCannotAttribute(t *testing.T) {
	otherDevice := map[string]any{"device_id": "another-device"}
	tests := []struct {
		name       string
		slotStatus models.SlotStatus
		setup      func(ca *slotCA)
	}{
		{name: "ActiveCertificateWithADifferentCommonName", slotStatus: models.SlotActive, setup: func(ca *slotCA) {
			ca.cert = activeDeviceCertificate("sn-1")
			ca.cert.Subject.CommonName = "another-device"
		}},
		{name: "ActiveCertificateAttachedToAnotherDevice", slotStatus: models.SlotActive, setup: func(ca *slotCA) {
			ca.cert = activeDeviceCertificate("sn-1")
			ca.cert.Metadata = map[string]any{models.DMSAttachedToDeviceKey: otherDevice}
		}},
		{name: "ActiveCACertificate", slotStatus: models.SlotActive, setup: func(ca *slotCA) {
			ca.cert = activeDeviceCertificate("sn-1")
			ca.cert.IsCA = true
		}},
		{name: "ActiveCertificateWithAMalformedAttachment", slotStatus: models.SlotActive, setup: func(ca *slotCA) {
			ca.cert = activeDeviceCertificate("sn-1")
			ca.cert.Metadata = map[string]any{models.DMSAttachedToDeviceKey: map[string]any{"device_id": 42}}
		}},
		{name: "HeldCertificateWithADifferentCommonName", slotStatus: models.SlotRevoke, setup: func(ca *slotCA) {
			ca.cert.Subject.CommonName = "another-device"
		}},
		{name: "HeldCertificateAttachedToAnotherDevice", slotStatus: models.SlotRevoke, setup: func(ca *slotCA) {
			ca.cert.Metadata[models.DMSAttachedToDeviceKey] = otherDevice
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc, ca := newSlotFixture(t, tc.slotStatus)
			tc.setup(ca)
			repo := svc.devicesStorage.(*slotDevicesRepo)

			_, err := svc.UpdateDeviceStatus(context.Background(), coreservices.UpdateDeviceStatusInput{ID: "dev-1", NewStatus: models.DeviceDecommissioned})
			require.ErrorIs(t, err, errs.ErrDeviceInvalidStatus)

			require.Empty(t, ca.updates)
			require.Equal(t, models.DeviceActive, repo.device.Status)
			require.Equal(t, tc.slotStatus, repo.device.IdentitySlot.Status)
			if tc.slotStatus == models.SlotRevoke {
				// A held certificate keeps the mark its CA release looks for: the device was never retired.
				require.Equal(t, "ca-1", ca.cert.Metadata[models.CAMetadataSuspendedByCascadeKey])
			}
		})
	}
}

func TestRevokingSlotRequiresAnExistingIdentity(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotActive)
	ca.repo.device.IdentitySlot = nil
	_, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{
		ID: "dev-1", Slot: revokedSlot(),
	})
	require.ErrorIs(t, err, errs.ErrDeviceInvalidStatus)
	require.Empty(t, ca.updates)
}

func TestRevokingSlotRejectsForeignCertificate(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotActive)
	ca.cert.Subject.CommonName = "another-device"

	_, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{
		ID: "dev-1", Slot: revokedSlot(),
	})
	require.ErrorIs(t, err, errs.ErrDeviceInvalidStatus)
	require.Empty(t, ca.updates)
	require.Equal(t, models.SlotActive, ca.repo.device.IdentitySlot.Status)
}

// A decommission whose certificates it cannot attribute fails and stores nothing, so no unattributable active or
// held certificate stays behind: the operator fixes the ownership metadata and retries. Malformed attachments and
// legacy CA certificates are not owned either.
func TestDecommissionFailsOnMalformedAttachmentsOrLegacyCACertificates(t *testing.T) {
	for _, tc := range []struct {
		name        string
		attachment  any
		certificate *models.X509Certificate
	}{
		{name: "null attachment"},
		{name: "null owner", attachment: map[string]any{"device_id": nil}},
		{name: "legacy CA flag", attachment: models.CAAttachedToDevice{DeviceID: "dev-1"}, certificate: &models.X509Certificate{IsCA: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, ca := newSlotFixture(t, models.SlotRevoke)
			ca.cert.Metadata[models.DMSAttachedToDeviceKey] = tc.attachment
			ca.cert.Certificate = tc.certificate

			_, err := svc.UpdateDeviceStatus(context.Background(), coreservices.UpdateDeviceStatusInput{ID: "dev-1", NewStatus: models.DeviceDecommissioned})
			require.ErrorIs(t, err, errs.ErrDeviceInvalidStatus)

			require.Empty(t, ca.updates)
			require.Equal(t, svc.devicesStorage.(*slotDevicesRepo).device.Status, models.DeviceActive)
			require.Equal(t, "ca-1", ca.cert.Metadata[models.CAMetadataSuspendedByCascadeKey])
		})
	}
}

func TestRevokingSlotWithDeletedCertificateIsRejected(t *testing.T) {
	svc, ca := newSlotFixture(t, models.SlotActive)
	ca.getErr = errs.ErrCertificateNotFound
	_, err := svc.UpdateDeviceIdentitySlot(context.Background(), coreservices.UpdateDeviceIdentitySlotInput{
		ID: "dev-1", Slot: revokedSlot(),
	})
	require.ErrorIs(t, err, errs.ErrDeviceInvalidStatus)
	require.Empty(t, ca.updates)
}
