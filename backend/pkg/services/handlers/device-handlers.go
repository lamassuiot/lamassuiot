package handlers

import (
	"context"
	"fmt"
	"slices"

	"github.com/cloudevents/sdk-go/v2/event"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services/eventhandling"
	"github.com/sirupsen/logrus"
)

func NewDeviceEventHandler(l *logrus.Entry, svc services.DeviceManagerService) *eventhandling.CloudEventHandler {
	return &eventhandling.CloudEventHandler{
		Logger: l,
		DispatchMap: map[string]func(context.Context, *event.Event) error{
			string(models.EventUpdateCertificateMetadataKey): func(ctx context.Context, m *event.Event) error { return updateCertMetaHandler(ctx, m, svc, l) },
			string(models.EventUpdateCertificateStatusKey):   func(ctx context.Context, m *event.Event) error { return updateCertStatusHandler(ctx, m, svc, l) },
		},
	}
}

func updateCertStatusHandler(ctx context.Context, event *event.Event, svc services.DeviceManagerService, lMessaging *logrus.Entry) error {
	cert, err := chelpers.GetEventBody[models.UpdateModel[models.Certificate]](event)
	if err != nil {
		err = fmt.Errorf("could not decode cloud event: %s", err)
		lMessaging.Error(err)
		return err
	}

	var attachedBy models.CAAttachedToDevice
	hasKey, err := helpers.GetMetadataToStruct(cert.Updated.Metadata, models.DMSAttachedToDeviceKey, &attachedBy)
	if err != nil {
		err = fmt.Errorf("could not decode metadata with key %s: %s", models.DMSAttachedToDeviceKey, err)
		lMessaging.Error(err)
		return err
	}

	if !hasKey {
		lMessaging.Tracef("skipping event %s, Certificate doesn't have %s key", event.Type(), models.DMSAttachedToDeviceKey)
		return nil
	}

	deviceID := attachedBy.DeviceID
	if deviceID == "" {
		deviceID = cert.Updated.Certificate.Subject.CommonName
	}
	dev, err := svc.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: deviceID,
	})
	if err != nil {
		err = fmt.Errorf("could not get device %s: %s", deviceID, err)
		lMessaging.Error(err)
		return err
	}

	if dev.Status == models.DeviceDecommissioned {
		lMessaging.Debugf("skipping event %s, device %s is decommissioned", event.Type(), deviceID)
		return nil
	}

	// The device manager does not write the slot of a decommissioned device, so a bound device can have none.
	if dev.IdentitySlot == nil {
		lMessaging.Debugf("skipping event %s, device %s has no identity slot", event.Type(), deviceID)
		return nil
	}

	if dev.IdentitySlot.Secrets[dev.IdentitySlot.ActiveVersion] != cert.Updated.SerialNumber {
		//event is not for the active certificate. Skip
		return nil
	}

	updated := false
	if cert.Updated.Status == models.StatusExpired {
		updated = true
		dev.IdentitySlot.Status = models.SlotExpired
	}

	if cert.Updated.Status == models.StatusRevoked {
		updated = true
		dev.IdentitySlot.Status = models.SlotRevoke
	}

	//This should be the case when the certificate is un-revoked/reinstated (from the OnHold revocation reason)
	if cert.Updated.Status == models.StatusActive {
		updated = true
		dev.IdentitySlot.Status = models.SlotActive
	}

	if updated {
		_, err = svc.UpdateDeviceIdentitySlot(ctx, services.UpdateDeviceIdentitySlotInput{
			ID:                    deviceID,
			Slot:                  *dev.IdentitySlot,
			SyncCertificateStatus: true,
		})
		if err != nil {
			err = fmt.Errorf("could not update ID slot to preventive for device %s: %s", deviceID, err)
			lMessaging.Error(err)
			return err
		}
	}
	return nil
}

func updateCertMetaHandler(ctx context.Context, event *event.Event, svc services.DeviceManagerService, lMessaging *logrus.Entry) error {
	certUpdate, err := chelpers.GetEventBody[models.UpdateModel[models.Certificate]](event)
	if err != nil {
		err = fmt.Errorf("could not decode cloud event: %s", err)
		lMessaging.Error(err)
		return err
	}

	// The device the DMS bound the certificate to. Bindings that recorded none, or a value the DMS did not write (the
	// metadata accepts any patch), fall back to the CommonName.
	var attachedBy models.CAAttachedToDevice
	if _, err := helpers.GetMetadataToStruct(certUpdate.Updated.Metadata, models.DMSAttachedToDeviceKey, &attachedBy); err != nil {
		lMessaging.Warnf("could not decode metadata with key %s, using the certificate CommonName: %s", models.DMSAttachedToDeviceKey, err)
		attachedBy = models.CAAttachedToDevice{}
	}
	deviceID := attachedBy.DeviceID
	if deviceID == "" {
		deviceID = certUpdate.Updated.Subject.CommonName
	}
	dev, err := svc.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: deviceID,
	})
	if err != nil {
		err = fmt.Errorf("could not get device %s: %s", deviceID, err)
		lMessaging.Error(err)
		return err
	}

	if dev.Status == models.DeviceDecommissioned {
		lMessaging.Debugf("skipping event %s, device %s is decommissioned", event.Type(), deviceID)
		return nil
	}

	// The device manager does not write the slot of a decommissioned device, so a bound device can have none.
	if dev.IdentitySlot == nil {
		lMessaging.Debugf("skipping event %s, device %s has no identity slot", event.Type(), deviceID)
		return nil
	}

	if dev.IdentitySlot.Secrets[dev.IdentitySlot.ActiveVersion] != certUpdate.Updated.SerialNumber {
		//event is not for the active certificate. Skip
		return nil
	}

	checkIfTriggered := func(crt models.Certificate, key string) bool {
		var deltas models.CAMetadataMonitoringExpirationDeltas
		hasKey, err := helpers.GetMetadataToStruct(crt.Metadata, models.CAMetadataMonitoringExpirationDeltasKey, &deltas)
		if err != nil {
			lMessaging.Errorf("could not decode metadata with key %s: %s", models.CAMetadataMonitoringExpirationDeltasKey, err)
			return false
		}

		if !hasKey {
			return false
		}

		idx := slices.IndexFunc(deltas, func(med models.MonitoringExpirationDelta) bool {
			if med.Name == key && med.Triggered {
				return true
			}
			return false
		})

		return idx != -1
	}

	criticalTriggered := checkIfTriggered(certUpdate.Updated, "Critical")
	if criticalTriggered {
		prevCriticalTriggered := checkIfTriggered(certUpdate.Previous, "Critical")
		if !prevCriticalTriggered {
			//no update
			dev.IdentitySlot.Status = models.SlotAboutToExpire
			_, err = svc.UpdateDeviceIdentitySlot(ctx, services.UpdateDeviceIdentitySlotInput{
				ID:   deviceID,
				Slot: *dev.IdentitySlot,
			})
			if err != nil {
				err = fmt.Errorf("could not update ID slot to critical for device %s: %s", deviceID, err)
				lMessaging.Error(err)
				return err
			}
		}
	}

	preventiveTriggered := checkIfTriggered(certUpdate.Updated, "Preventive")
	if preventiveTriggered {
		prevPreventiveTriggered := checkIfTriggered(certUpdate.Previous, "Preventive")
		if !prevPreventiveTriggered {
			//no update
			dev.IdentitySlot.Status = models.SlotRenewalWindow
			_, err = svc.UpdateDeviceIdentitySlot(ctx, services.UpdateDeviceIdentitySlotInput{
				ID:   deviceID,
				Slot: *dev.IdentitySlot,
			})
			if err != nil {
				err = fmt.Errorf("could not update ID slot to preventive for device %s: %s", deviceID, err)
				lMessaging.Error(err)
				return err
			}
		}
	}

	return nil
}
