package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"testing"

	"github.com/cloudevents/sdk-go/v2/event"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// The handler only syncs the slot with the status its certificate already has. If it did not say so, the update would
// re-revoke the certificate that a CA hold put on hold, with Unspecified, and delete the mark that releasing the CA
// looks for: the release would no longer reinstate the device.
func TestCertificateStatusHandlerOnlySyncsTheSlotWithTheCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	x509Cert, err := chelpers.GenerateSelfSignedCertificate(key, "dev-1")
	require.NoError(t, err)

	cert := models.Certificate{
		SerialNumber: "sn-1", Status: models.StatusRevoked, RevocationReason: ocsp.CertificateHold,
		Certificate: (*models.X509Certificate)(x509Cert),
		Metadata:    map[string]any{models.DMSAttachedToDeviceKey: map[string]any{"device_id": "dev-1"}},
	}
	e := event.New()
	require.NoError(t, e.SetData(event.ApplicationJSON, models.UpdateModel[models.Certificate]{Updated: cert}))

	device := &models.Device{ID: "dev-1", IdentitySlot: &models.Slot[string]{
		Status: models.SlotActive, Secrets: map[int]string{0: "sn-1"},
	}}
	svc := &svcmock.MockDeviceManagerService{}
	svc.On("GetDeviceByID", mock.Anything, services.GetDeviceByIDInput{ID: "dev-1"}).Return(device, nil)
	svc.On("UpdateDeviceIdentitySlot", mock.Anything, mock.Anything).Return(device, nil)

	logger := logrus.New()
	logger.SetOutput(io.Discard)
	require.NoError(t, updateCertStatusHandler(context.Background(), &e, svc, logrus.NewEntry(logger)))

	svc.AssertCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.MatchedBy(func(in services.UpdateDeviceIdentitySlotInput) bool {
		return in.ID == "dev-1" && in.Slot.Status == models.SlotRevoke && in.SyncCertificateStatus
	}))
}

// certWithCN builds a certificate whose CommonName is cn, with the given serial number and metadata.
func certWithCN(t *testing.T, cn, sn string, metadata map[string]any) models.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	x509Cert, err := chelpers.GenerateSelfSignedCertificate(key, cn)
	require.NoError(t, err)
	return models.Certificate{
		SerialNumber: sn,
		Subject:      models.Subject{CommonName: cn},
		Certificate:  (*models.X509Certificate)(x509Cert),
		Metadata:     metadata,
	}
}

func certUpdateEvent(t *testing.T, previous, updated models.Certificate) *event.Event {
	t.Helper()
	e := event.New()
	require.NoError(t, e.SetData(event.ApplicationJSON, models.UpdateModel[models.Certificate]{Previous: previous, Updated: updated}))
	return &e
}

// decommissionedDeviceMock returns a mock whose device "dev-1" is decommissioned with active certificate "sn-1", and
// whose slot writes fail as the device manager fails them for such a device.
func decommissionedDeviceMock() *svcmock.MockDeviceManagerService {
	device := &models.Device{ID: "dev-1", Status: models.DeviceDecommissioned, IdentitySlot: &models.Slot[string]{
		Status: models.SlotRevoke, Secrets: map[int]string{0: "sn-1"},
	}}
	svc := &svcmock.MockDeviceManagerService{}
	svc.On("GetDeviceByID", mock.Anything, services.GetDeviceByIDInput{ID: "dev-1"}).Return(device, nil)
	svc.On("UpdateDeviceIdentitySlot", mock.Anything, mock.Anything).Return((*models.Device)(nil), errs.ErrDeviceInvalidStatus)
	return svc
}

func discardLogger() *logrus.Entry {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	return logrus.NewEntry(logger)
}

// deviceManagerMock knows only the device dev; looking up any other device fails as it would in the device manager.
func deviceManagerMock(dev *models.Device) *svcmock.MockDeviceManagerService {
	svc := &svcmock.MockDeviceManagerService{}
	svc.On("GetDeviceByID", mock.Anything, services.GetDeviceByIDInput{ID: dev.ID}).Return(dev, nil)
	svc.On("GetDeviceByID", mock.Anything, mock.Anything).Return((*models.Device)(nil), errs.ErrDeviceNotFound)
	svc.On("UpdateDeviceIdentitySlot", mock.Anything, mock.Anything).Return(dev, nil)
	return svc
}

func activeDevice(id, sn string) *models.Device {
	return &models.Device{ID: id, IdentitySlot: &models.Slot[string]{Status: models.SlotActive, Secrets: map[int]string{0: sn}}}
}

func attachedTo(deviceID string) map[string]any {
	return map[string]any{"authorized_by": map[string]any{"ra_id": "dms-1"}, "device_id": deviceID}
}

func renewalWindowTriggered(triggered bool) []map[string]any {
	return []map[string]any{{"name": "Preventive", "delta": "3m", "triggered": triggered}}
}

func slotUpdatedTo(id string, status models.SlotStatus) any {
	return mock.MatchedBy(func(in services.UpdateDeviceIdentitySlotInput) bool {
		return in.ID == id && in.Slot.Status == status
	})
}

// The device is the one the DMS recorded when it bound the certificate, even when the certificate CommonName names
// something else.
func TestCertificateStatusHandlerFindsTheDeviceInTheBindingMetadata(t *testing.T) {
	cert := certWithCN(t, "ES", "sn-1", map[string]any{models.DMSAttachedToDeviceKey: attachedTo("dev-1")})
	cert.Status = models.StatusRevoked
	cert.RevocationReason = ocsp.Unspecified

	svc := deviceManagerMock(activeDevice("dev-1", "sn-1"))
	require.NoError(t, updateCertStatusHandler(context.Background(), certUpdateEvent(t, models.Certificate{}, cert), svc, discardLogger()))

	svc.AssertCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, slotUpdatedTo("dev-1", models.SlotRevoke))
}

// A binding that recorded no device ID falls back to the certificate CommonName.
func TestCertificateStatusHandlerFallsBackToTheCommonName(t *testing.T) {
	cert := certWithCN(t, "dev-1", "sn-1", map[string]any{models.DMSAttachedToDeviceKey: map[string]any{}})
	cert.Status = models.StatusRevoked
	cert.RevocationReason = ocsp.Unspecified

	svc := deviceManagerMock(activeDevice("dev-1", "sn-1"))
	require.NoError(t, updateCertStatusHandler(context.Background(), certUpdateEvent(t, models.Certificate{}, cert), svc, discardLogger()))

	svc.AssertCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, slotUpdatedTo("dev-1", models.SlotRevoke))
}

func TestCertificateMetadataHandlerFindsTheDeviceInTheBindingMetadata(t *testing.T) {
	previous := certWithCN(t, "ES", "sn-1", map[string]any{
		models.DMSAttachedToDeviceKey:                  attachedTo("dev-1"),
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(false),
	})
	updated := previous
	updated.Metadata = map[string]any{
		models.DMSAttachedToDeviceKey:                  attachedTo("dev-1"),
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(true),
	}

	svc := deviceManagerMock(activeDevice("dev-1", "sn-1"))
	require.NoError(t, updateCertMetaHandler(context.Background(), certUpdateEvent(t, previous, updated), svc, discardLogger()))

	svc.AssertCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, slotUpdatedTo("dev-1", models.SlotRenewalWindow))
}

// A binding can name a device that has no identity slot: the device manager does not write the slot of a
// decommissioned device. There is no slot to sync, so the event is skipped.
func TestCertificateStatusHandlerSkipsADeviceWithoutSlot(t *testing.T) {
	cert := certWithCN(t, "ES", "sn-1", map[string]any{models.DMSAttachedToDeviceKey: attachedTo("dev-1")})
	cert.Status = models.StatusRevoked
	cert.RevocationReason = ocsp.Unspecified

	svc := deviceManagerMock(&models.Device{ID: "dev-1"})
	require.NotPanics(t, func() {
		require.NoError(t, updateCertStatusHandler(context.Background(), certUpdateEvent(t, models.Certificate{}, cert), svc, discardLogger()))
	})

	svc.AssertNotCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.Anything)
}

func TestCertificateMetadataHandlerSkipsADeviceWithoutSlot(t *testing.T) {
	previous := certWithCN(t, "ES", "sn-1", map[string]any{
		models.DMSAttachedToDeviceKey:                  attachedTo("dev-1"),
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(false),
	})
	updated := previous
	updated.Metadata = map[string]any{
		models.DMSAttachedToDeviceKey:                  attachedTo("dev-1"),
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(true),
	}

	svc := deviceManagerMock(&models.Device{ID: "dev-1"})
	require.NotPanics(t, func() {
		require.NoError(t, updateCertMetaHandler(context.Background(), certUpdateEvent(t, previous, updated), svc, discardLogger()))
	})

	svc.AssertNotCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.Anything)
}

// The binding key can hold a value the DMS did not write, since certificate metadata accepts any JSON patch. The
// handler then finds the device by the CommonName, as it did before it read the binding, instead of failing the event.
func TestCertificateMetadataHandlerFallsBackToTheCommonNameOnAnUnreadableBinding(t *testing.T) {
	previous := certWithCN(t, "dev-1", "sn-1", map[string]any{
		models.DMSAttachedToDeviceKey:                  "dms-1",
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(false),
	})
	updated := previous
	updated.Metadata = map[string]any{
		models.DMSAttachedToDeviceKey:                  "dms-1",
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(true),
	}

	svc := deviceManagerMock(activeDevice("dev-1", "sn-1"))
	require.NoError(t, updateCertMetaHandler(context.Background(), certUpdateEvent(t, previous, updated), svc, discardLogger()))

	svc.AssertCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, slotUpdatedTo("dev-1", models.SlotRenewalWindow))
}

func TestCertificateMetadataHandlerFallsBackToTheCommonName(t *testing.T) {
	previous := certWithCN(t, "dev-1", "sn-1", map[string]any{
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(false),
	})
	updated := previous
	updated.Metadata = map[string]any{
		models.CAMetadataMonitoringExpirationDeltasKey: renewalWindowTriggered(true),
	}

	svc := deviceManagerMock(activeDevice("dev-1", "sn-1"))
	require.NoError(t, updateCertMetaHandler(context.Background(), certUpdateEvent(t, previous, updated), svc, discardLogger()))

	svc.AssertCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, slotUpdatedTo("dev-1", models.SlotRenewalWindow))
}

// Decommissioning a device revokes its certificate, and that revocation reaches this handler. The device is retired,
// so the event has nothing to sync: the handler must not fail on it.
func TestCertificateStatusHandlerSkipsDecommissionedDevices(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	x509Cert, err := chelpers.GenerateSelfSignedCertificate(key, "dev-1")
	require.NoError(t, err)

	cert := models.Certificate{
		SerialNumber: "sn-1", Status: models.StatusRevoked, RevocationReason: ocsp.CessationOfOperation,
		Certificate: (*models.X509Certificate)(x509Cert),
		Metadata:    map[string]any{models.DMSAttachedToDeviceKey: map[string]any{"device_id": "dev-1"}},
	}
	e := event.New()
	require.NoError(t, e.SetData(event.ApplicationJSON, models.UpdateModel[models.Certificate]{Updated: cert}))

	svc := decommissionedDeviceMock()
	require.NoError(t, updateCertStatusHandler(context.Background(), &e, svc, discardLogger()))
	svc.AssertNotCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.Anything)
}

// The expiration monitoring of the certificate of a decommissioned device has nothing to update on the device.
func TestCertificateMetadataHandlerSkipsDecommissionedDevices(t *testing.T) {
	deltas := func(triggered bool) map[string]any {
		return map[string]any{models.CAMetadataMonitoringExpirationDeltasKey: models.CAMetadataMonitoringExpirationDeltas{
			{Name: "Preventive", Triggered: triggered},
		}}
	}
	updated := models.Certificate{SerialNumber: "sn-1", Subject: models.Subject{CommonName: "dev-1"}, Metadata: deltas(true)}
	previous := models.Certificate{SerialNumber: "sn-1", Subject: models.Subject{CommonName: "dev-1"}, Metadata: deltas(false)}
	e := event.New()
	require.NoError(t, e.SetData(event.ApplicationJSON, models.UpdateModel[models.Certificate]{Updated: updated, Previous: previous}))

	svc := decommissionedDeviceMock()
	require.NoError(t, updateCertMetaHandler(context.Background(), &e, svc, discardLogger()))
	svc.AssertNotCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.Anything)
}

// monitoringDeltas returns certificate metadata whose Preventive and Critical expiration deltas are triggered as given.
func monitoringDeltas(preventive, critical bool) map[string]any {
	return map[string]any{
		models.DMSAttachedToDeviceKey: map[string]any{"device_id": "dev-1"},
		models.CAMetadataMonitoringExpirationDeltasKey: models.CAMetadataMonitoringExpirationDeltas{
			{Name: "Preventive", Triggered: preventive},
			{Name: "Critical", Triggered: critical},
		},
	}
}

// activeDeviceMock returns a mock whose device "dev-1" is active with certificate "sn-1" in a slot with status slot,
// and records the slot writes.
func activeDeviceMock(slot models.SlotStatus) *svcmock.MockDeviceManagerService {
	device := &models.Device{ID: "dev-1", Status: models.DeviceActive, IdentitySlot: &models.Slot[string]{
		Status: slot, Secrets: map[int]string{0: "sn-1"},
	}}
	svc := &svcmock.MockDeviceManagerService{}
	svc.On("GetDeviceByID", mock.Anything, services.GetDeviceByIDInput{ID: "dev-1"}).Return(device, nil)
	svc.On("UpdateDeviceIdentitySlot", mock.Anything, mock.Anything).Return(device, nil)
	return svc
}

// slotWrites returns the slot statuses the handler wrote, in order.
func slotWrites(svc *svcmock.MockDeviceManagerService) []models.SlotStatus {
	var statuses []models.SlotStatus
	for _, call := range svc.Calls {
		if call.Method == "UpdateDeviceIdentitySlot" {
			statuses = append(statuses, call.Arguments.Get(1).(services.UpdateDeviceIdentitySlotInput).Slot.Status)
		}
	}
	return statuses
}

func reactivationEvent(t *testing.T, preventive, critical bool) *event.Event {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	x509Cert, err := chelpers.GenerateSelfSignedCertificate(key, "dev-1")
	require.NoError(t, err)

	cert := models.Certificate{
		SerialNumber: "sn-1", Status: models.StatusActive,
		Certificate: (*models.X509Certificate)(x509Cert),
		Metadata:    monitoringDeltas(preventive, critical),
	}
	e := event.New()
	require.NoError(t, e.SetData(event.ApplicationJSON, models.UpdateModel[models.Certificate]{Updated: cert}))
	return &e
}

// Releasing a hold reactivates the certificate. The slot gets back the status its expiration deltas already reached:
// those deltas are triggered for good, so the monitoring would never report them again.
func TestReactivatedCertificateGetsTheStatusOfItsTriggeredDeltas(t *testing.T) {
	tests := []struct {
		name                 string
		preventive, critical bool
		expected             models.SlotStatus
	}{
		{name: "NoDeltaTriggered", expected: models.SlotActive},
		{name: "PreventiveTriggered", preventive: true, expected: models.SlotRenewalWindow},
		{name: "CriticalTriggered", preventive: true, critical: true, expected: models.SlotAboutToExpire},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := activeDeviceMock(models.SlotRevoke)
			require.NoError(t, updateCertStatusHandler(context.Background(), reactivationEvent(t, tc.preventive, tc.critical), svc, discardLogger()))

			require.Equal(t, []models.SlotStatus{tc.expected}, slotWrites(svc))
			svc.AssertCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.MatchedBy(func(in services.UpdateDeviceIdentitySlotInput) bool {
				return in.SyncCertificateStatus
			}))
		})
	}
}

func deltasEvent(t *testing.T, previousPreventive, previousCritical, preventive, critical bool) *event.Event {
	t.Helper()
	updated := models.Certificate{SerialNumber: "sn-1", Subject: models.Subject{CommonName: "dev-1"}, Metadata: monitoringDeltas(preventive, critical)}
	previous := models.Certificate{SerialNumber: "sn-1", Subject: models.Subject{CommonName: "dev-1"}, Metadata: monitoringDeltas(previousPreventive, previousCritical)}
	e := event.New()
	require.NoError(t, e.SetData(event.ApplicationJSON, models.UpdateModel[models.Certificate]{Updated: updated, Previous: previous}))
	return &e
}

// When both deltas trigger in the same pass of the monitoring (it was paused by a hold, or its period is longer than
// the gap between the deltas), the device ends in the most severe status.
func TestBothDeltasTriggeringAtOnceLeaveTheDeviceExpiringSoon(t *testing.T) {
	svc := activeDeviceMock(models.SlotActive)
	require.NoError(t, updateCertMetaHandler(context.Background(), deltasEvent(t, false, false, true, true), svc, discardLogger()))

	writes := slotWrites(svc)
	require.NotEmpty(t, writes)
	require.Equal(t, models.SlotAboutToExpire, writes[len(writes)-1])
	require.NotContains(t, writes, models.SlotRenewalWindow)
}

// A Preventive delta that triggers in the same update as an already triggered Critical one must not bring an expiring
// device back to the renewal window: the slot keeps its status.
func TestPreventiveDeltaDoesNotDowngradeAnExpiringDevice(t *testing.T) {
	svc := activeDeviceMock(models.SlotAboutToExpire)
	device, err := svc.GetDeviceByID(context.Background(), services.GetDeviceByIDInput{ID: "dev-1"})
	require.NoError(t, err)
	device.Status = models.DeviceAboutToExpire
	require.NoError(t, updateCertMetaHandler(context.Background(), deltasEvent(t, false, true, true, true), svc, discardLogger()))

	require.Empty(t, slotWrites(svc))
}

func TestRetriedDeltaRepairsDeviceStatusAfterSlotWasSaved(t *testing.T) {
	device := &models.Device{ID: "dev-1", Status: models.DeviceRenewalWindow, IdentitySlot: &models.Slot[string]{
		Status: models.SlotAboutToExpire, Secrets: map[int]string{0: "sn-1"},
	}}
	svc := &svcmock.MockDeviceManagerService{}
	svc.On("GetDeviceByID", mock.Anything, services.GetDeviceByIDInput{ID: "dev-1"}).Return(device, nil)
	svc.On("UpdateDeviceIdentitySlot", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		input := args.Get(1).(services.UpdateDeviceIdentitySlotInput)
		if input.Slot.Status == models.SlotAboutToExpire {
			device.Status = models.DeviceAboutToExpire
		}
	}).Return(device, nil)

	require.NoError(t, updateCertMetaHandler(context.Background(), deltasEvent(t, true, false, true, true), svc, discardLogger()))
	require.Equal(t, models.DeviceAboutToExpire, device.Status)
}

// A device whose certificate is attached but whose identity slot was never written (the bind failed after patching the
// certificate metadata) has no slot to sync: the handlers skip it instead of panicking.
func TestHandlersSkipDevicesWithoutIdentitySlot(t *testing.T) {
	newSvc := func() *svcmock.MockDeviceManagerService {
		svc := &svcmock.MockDeviceManagerService{}
		svc.On("GetDeviceByID", mock.Anything, services.GetDeviceByIDInput{ID: "dev-1"}).Return(&models.Device{ID: "dev-1", Status: models.DeviceNoIdentity}, nil)
		return svc
	}

	svc := newSvc()
	require.NoError(t, updateCertStatusHandler(context.Background(), reactivationEvent(t, false, false), svc, discardLogger()))
	svc.AssertNotCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.Anything)

	svc = newSvc()
	require.NoError(t, updateCertMetaHandler(context.Background(), deltasEvent(t, false, false, true, false), svc, discardLogger()))
	svc.AssertNotCalled(t, "UpdateDeviceIdentitySlot", mock.Anything, mock.Anything)
}

// The usual path keeps working: each delta moves the device one step when it triggers.
func TestEachDeltaMovesTheDeviceWhenItTriggers(t *testing.T) {
	svc := activeDeviceMock(models.SlotActive)
	require.NoError(t, updateCertMetaHandler(context.Background(), deltasEvent(t, false, false, true, false), svc, discardLogger()))
	require.Equal(t, []models.SlotStatus{models.SlotRenewalWindow}, slotWrites(svc))

	svc = activeDeviceMock(models.SlotRenewalWindow)
	require.NoError(t, updateCertMetaHandler(context.Background(), deltasEvent(t, true, false, true, true), svc, discardLogger()))
	require.Equal(t, []models.SlotStatus{models.SlotAboutToExpire}, slotWrites(svc))
}

// A metadata change that triggers no delta leaves the slot alone.
func TestMetadataChangeWithoutNewDeltaLeavesTheSlot(t *testing.T) {
	svc := activeDeviceMock(models.SlotRenewalWindow)
	require.NoError(t, updateCertMetaHandler(context.Background(), deltasEvent(t, true, false, true, false), svc, discardLogger()))
	require.Empty(t, slotWrites(svc))
}
