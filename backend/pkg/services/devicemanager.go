package services

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ocsp"
)

var deviceValidate *validator.Validate

const defaultDeviceEventSource = models.DeviceManagerSource

type DeviceMiddleware func(services.DeviceManagerService) services.DeviceManagerService

type DeviceManagerServiceBackend struct {
	devicesStorage storage.DeviceManagerRepo
	caClient       services.CAService
	service        services.DeviceManagerService
	logger         *logrus.Entry
}

type DeviceManagerBuilder struct {
	Logger         *logrus.Entry
	CAClient       services.CAService
	DevicesStorage storage.DeviceManagerRepo
}

func NewDeviceManagerService(builder DeviceManagerBuilder) services.DeviceManagerService {
	deviceValidate = validator.New()
	svc := &DeviceManagerServiceBackend{
		caClient:       builder.CAClient,
		devicesStorage: builder.DevicesStorage,
		logger:         builder.Logger,
	}

	svc.service = svc
	return svc
}

func (svc *DeviceManagerServiceBackend) SetService(service services.DeviceManagerService) {
	svc.service = service
}

func (svc *DeviceManagerServiceBackend) GetDevicesStats(ctx context.Context, input services.GetDevicesStatsInput) (*models.DevicesStats, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Validate that status filters are not provided
	if input.QueryParameters != nil {
		for _, filter := range input.QueryParameters.Filters {
			if filter.Field == "status" {
				lFunc.Errorf("status filter is not allowed in GetDevicesStats")
				return nil, errs.ErrValidateBadRequest
			}
		}
	}

	stats := models.DevicesStats{
		TotalDevices:  -1,
		DevicesStatus: map[models.DeviceStatus]int{},
	}

	allStatus := []models.DeviceStatus{
		models.DeviceNoIdentity,
		models.DeviceActive,
		models.DeviceRenewalWindow,
		models.DeviceAboutToExpire,
		models.DeviceExpired,
		models.DeviceRevoked,
		models.DeviceDecommissioned,
	}

	for _, status := range allStatus {
		// Build query parameters with status filter added
		statusQueryParams := addStatusFilter(input.QueryParameters, status)
		nmbr, err := svc.devicesStorage.Count(ctx, statusQueryParams)
		if err != nil {
			lFunc.Errorf("could not count devices in %s status: %s", status, err)
			stats.DevicesStatus[status] = -1
		} else {
			stats.DevicesStatus[status] = nmbr
		}
	}

	nmbr, err := svc.devicesStorage.Count(ctx, input.QueryParameters)
	if err != nil {
		lFunc.Errorf("could not count devices: %s", err)
		stats.TotalDevices = -1
	} else {
		stats.TotalDevices = nmbr
	}

	return &stats, nil
}

// addStatusFilter creates a new QueryParameters with the status filter added.
// This is used to count devices by status while preserving other filters.
func addStatusFilter(queryParams *resources.QueryParameters, status models.DeviceStatus) *resources.QueryParameters {
	// If queryParams is nil, create a new one with just the status filter
	if queryParams == nil {
		return &resources.QueryParameters{
			Filters: []resources.FilterOption{
				{
					Field:           "status",
					FilterOperation: resources.EnumEqual,
					Value:           string(status),
				},
			},
		}
	}

	// Create a copy of the existing query parameters
	statusQueryParams := &resources.QueryParameters{
		Sort:         queryParams.Sort,
		PageSize:     queryParams.PageSize,
		NextBookmark: queryParams.NextBookmark,
		Filters:      make([]resources.FilterOption, 0, len(queryParams.Filters)+1),
	}

	// Copy existing filters, removing any existing status filters to avoid conflicts
	for _, filter := range queryParams.Filters {
		if filter.Field != "status" {
			statusQueryParams.Filters = append(statusQueryParams.Filters, filter)
		}
	}

	// Add the new status filter
	statusQueryParams.Filters = append(statusQueryParams.Filters, resources.FilterOption{
		Field:           "status",
		FilterOperation: resources.EnumEqual,
		Value:           string(status),
	})

	return statusQueryParams
}

func toDeviceEventRecord(deviceID string, eventTS time.Time, event models.DeviceEvent) *models.DeviceEventRecord {
	if eventTS.IsZero() {
		eventTS = time.Now()
	}

	source := event.Source
	if source == "" {
		source = defaultDeviceEventSource
	}

	// Normalize nil → empty map so the row stores {} (matching the OpenAPI object schema)
	// rather than JSON null, which would also surface inconsistently to API consumers.
	structuredFields := event.StructuredFields
	if structuredFields == nil {
		structuredFields = map[string]any{}
	}

	return &models.DeviceEventRecord{
		ID:               uuid.NewV7().String(),
		DeviceID:         deviceID,
		EventTS:          eventTS,
		EventType:        string(event.EventType),
		Description:      event.EventDescriptions,
		Source:           source,
		StructuredFields: structuredFields,
	}
}

func (svc DeviceManagerServiceBackend) persistDeviceEvent(ctx context.Context, deviceID string, eventTS time.Time, event models.DeviceEvent) error {
	_, err := svc.devicesStorage.DeviceEvents().Insert(ctx, toDeviceEventRecord(deviceID, eventTS, event))
	return err
}

func deviceEventFromRecord(record models.DeviceEventRecord) models.DeviceEvent {
	return models.DeviceEvent{
		ID:                record.ID,
		EventTS:           record.EventTS,
		EventType:         models.DeviceEventType(record.EventType),
		EventDescriptions: record.Description,
		Source:            record.Source,
		StructuredFields:  record.StructuredFields,
	}
}

func (svc DeviceManagerServiceBackend) CreateDevice(ctx context.Context, input services.CreateDeviceInput) (*models.Device, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	if input.Metadata == nil {
		input.Metadata = map[string]any{}
	}

	if input.Tags == nil {
		input.Tags = []string{}
	}

	// The storage engine also reports a duplicate as ErrDeviceAlreadyExists, which covers concurrent creates.
	if exists, _, err := svc.devicesStorage.SelectExists(ctx, input.ID); err != nil {
		lFunc.Errorf("could not check if device %s exists in storage engine: %s", input.ID, err)
		return nil, err
	} else if exists {
		lFunc.Errorf("device %s already exists in storage engine", input.ID)
		return nil, errs.ErrDeviceAlreadyExists
	}

	lFunc.Debugf("creating %s device", input.ID)
	now := time.Now()

	device := &models.Device{
		ID:                input.ID,
		IdentitySlot:      nil,
		Status:            models.DeviceNoIdentity,
		ExtraSlots:        map[string]*models.Slot[any]{},
		Tags:              input.Tags,
		Metadata:          input.Metadata,
		Icon:              input.Icon,
		IconColor:         input.IconColor,
		DMSOwner:          input.DMSID,
		CreationTimestamp: now,
	}

	dev, err := svc.devicesStorage.Insert(ctx, device)
	if err != nil {
		lFunc.Errorf("could not insert device %s in storage engine: %s", input.ID, err)
		return nil, err
	}

	if err = svc.persistDeviceEvent(ctx, dev.ID, now, models.DeviceEvent{EventType: models.DeviceEventTypeCreated}); err != nil {
		lFunc.Errorf("could not persist creation event for device %s: %s", input.ID, err)
		if rollbackErr := svc.devicesStorage.Delete(ctx, dev.ID); rollbackErr != nil {
			lFunc.Errorf("could not rollback device %s after event persistence failure: %s", input.ID, rollbackErr)
		}
		return nil, err
	}

	return dev, nil
}

func (svc DeviceManagerServiceBackend) GetDevices(ctx context.Context, input services.GetDevicesInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Debugf("getting all devices")
	applyFunc := input.ApplyFunc
	if applyFunc == nil {
		applyFunc = func(models.Device) {}
	}

	return svc.devicesStorage.SelectAll(ctx, input.ExhaustiveRun, applyFunc, input.QueryParameters, nil)
}

func (svc DeviceManagerServiceBackend) GetDeviceByDMS(ctx context.Context, input services.GetDevicesByDMSInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Debugf("getting all devices owned by DMS with ID=%s", input.DMSID)
	applyFunc := input.ApplyFunc
	if applyFunc == nil {
		applyFunc = func(models.Device) {}
	}

	return svc.devicesStorage.SelectByDMS(ctx, input.DMSID, input.ExhaustiveRun, applyFunc, input.QueryParameters, nil)
}

func (svc DeviceManagerServiceBackend) GetDeviceByID(ctx context.Context, input services.GetDeviceByIDInput) (*models.Device, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}
	lFunc.Debugf("checking if device '%s' exists", input.ID)
	exists, device, err := svc.devicesStorage.SelectExists(ctx, input.ID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if device '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	} else if !exists {
		lFunc.Errorf("device %s can not be found in storage engine", input.ID)
		return nil, errs.ErrDeviceNotFound
	}

	return device, nil
}

func (svc DeviceManagerServiceBackend) GetDeviceEvents(ctx context.Context, input services.GetDeviceEventsInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return "", errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if device '%s' exists", input.DeviceID)
	exists, _, err := svc.devicesStorage.SelectExists(ctx, input.DeviceID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if device '%s' exists in storage engine: %s", input.DeviceID, err)
		return "", err
	} else if !exists {
		lFunc.Errorf("device %s can not be found in storage engine", input.DeviceID)
		return "", errs.ErrDeviceNotFound
	}

	// Default sort: latest events first
	if input.QueryParameters == nil {
		input.QueryParameters = &resources.QueryParameters{}
	}
	if input.QueryParameters.Sort.SortField == "" {
		input.QueryParameters.Sort = resources.SortOptions{
			SortField: "event_ts",
			SortMode:  resources.SortModeDesc,
		}
	}

	applyFunc := input.ApplyFunc
	if applyFunc == nil {
		applyFunc = func(models.DeviceEvent) {}
	}

	return svc.devicesStorage.DeviceEvents().SelectByDeviceID(ctx, storage.StorageListRequest[models.DeviceEventRecord]{
		ExhaustiveRun: input.ExhaustiveRun,
		QueryParams:   input.QueryParameters,
		ApplyFunc: func(event models.DeviceEventRecord) {
			applyFunc(deviceEventFromRecord(event))
		},
	}, input.DeviceID)
}

func (svc DeviceManagerServiceBackend) CreateDeviceEvent(ctx context.Context, input services.CreateDeviceEventInput) (*models.DeviceEvent, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if device '%s' exists", input.DeviceID)
	exists, _, err := svc.devicesStorage.SelectExists(ctx, input.DeviceID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if device '%s' exists in storage engine: %s", input.DeviceID, err)
		return nil, err
	} else if !exists {
		lFunc.Errorf("device %s can not be found in storage engine", input.DeviceID)
		return nil, errs.ErrDeviceNotFound
	}

	event := models.DeviceEvent{
		EventType:         input.Type,
		EventDescriptions: input.Description,
		Source:            input.Source,
		StructuredFields:  input.StructuredFields,
	}

	record := toDeviceEventRecord(input.DeviceID, input.Timestamp, event)
	_, err = svc.devicesStorage.DeviceEvents().Insert(ctx, record)
	if err != nil {
		lFunc.Errorf("could not persist event for device %s: %s", input.DeviceID, err)
		return nil, err
	}

	domainEvent := deviceEventFromRecord(*record)
	return &domainEvent, nil
}

func (svc DeviceManagerServiceBackend) UpdateDeviceStatus(ctx context.Context, input services.UpdateDeviceStatusInput) (*models.Device, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}
	lFunc.Debugf("checking if device '%s' exists", input.ID)
	exists, device, err := svc.devicesStorage.SelectExists(ctx, input.ID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if device '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	} else if !exists {
		lFunc.Errorf("device %s can not be found in storage engine", input.ID)
		return nil, errs.ErrDeviceNotFound
	}

	if device.Status == input.NewStatus {
		lFunc.Warnf("skipping update. Device already in %s status", input.NewStatus)
		return device, nil
	} else if device.Status == models.DeviceDecommissioned {
		lFunc.Warnf("skipping update. Device decommissioned")
		return device, nil
	}

	var statusEvent *models.DeviceEvent
	statusEventTS := time.Time{}
	// newSlot is the identity slot to store with the status, nil to leave it as it is.
	var newSlot *models.Slot[string]

	if input.NewStatus == models.DeviceDecommissioned {
		statusEventTS = time.Now()
		statusEvent = &models.DeviceEvent{
			EventType: models.DeviceEventTypeStatusDecommissioned,
		}

		// The certificate is revoked before the decommission is stored: if the revocation fails, the decommission
		// fails and nothing changed, so the caller can retry. The storage keeps the device handler, which reacts to the
		// revocation with a read from before the decommission, from overwriting it.
		if err := svc.revokeIdentityForGood(ctx, lFunc, device); err != nil {
			lFunc.Errorf("aborting decommission of device %s: %s", input.ID, err)
			return nil, err
		}

		idSlot := device.IdentitySlot
		if idSlot != nil && idSlot.Status != models.SlotExpired && idSlot.Status != models.SlotRevoke {
			idSlot.Status = models.SlotRevoke
			newSlot = idSlot
		}
	} else {
		statusEventTS = time.Now()
		statusEvent = &models.DeviceEvent{
			EventType:         models.DeviceEventTypeStatusUpdated,
			EventDescriptions: fmt.Sprintf("Status updated from '%s' to '%s'", device.Status, input.NewStatus),
		}
	}

	lFunc.Debugf("updating %s device status to %s", input.ID, input.NewStatus)
	device, err = svc.devicesStorage.UpdateStatus(ctx, input.ID, input.NewStatus, newSlot)
	if err != nil {
		lFunc.Errorf("error while updating %s device status. could not update DB: %s", input.ID, err)
		return nil, err
	}

	if statusEvent != nil {
		// Best-effort: the device row is already committed; failing here would leave the
		// caller thinking the status change was rolled back when it wasn't. Log and proceed.
		if eventErr := svc.persistDeviceEvent(ctx, device.ID, statusEventTS, *statusEvent); eventErr != nil {
			lFunc.Errorf("could not persist status event for device %s (status change still applied): %s", device.ID, eventErr)
		}
	}

	lFunc.Debugf("device %s status updated. new status: %s", input.ID, input.NewStatus)
	return device, nil
}

// revokeIdentityForGood revokes, with cessationOfOperation, every certificate of the identity slot of a device being
// decommissioned that is active or on hold, not only its active version: older versions stay active when the DMS does
// not revoke on re-enrollment, and a certificate on hold comes back when its hold is released, for example by the
// release of the CA that put it on hold. The CA, not the status of the slot, tells what is still valid. Certificates
// revoked for good or expired are left as they are, so a retry only revokes what is left. A certificate the device
// cannot be verified to own fails the decommission: revoking it could break another device, and leaving it behind
// keeps the device with a valid identity.
func (svc DeviceManagerServiceBackend) revokeIdentityForGood(ctx context.Context, lFunc *logrus.Entry, device *models.Device) error {
	idSlot := device.IdentitySlot
	if idSlot == nil {
		return nil
	}

	versions := slices.Sorted(maps.Keys(idSlot.Secrets))
	for _, version := range versions {
		if err := svc.revokeCertificateForGood(ctx, lFunc, device.ID, idSlot.Secrets[version]); err != nil {
			return err
		}
	}
	return nil
}

func activeIdentitySerial(device *models.Device) string {
	if device.IdentitySlot == nil {
		return ""
	}
	return device.IdentitySlot.Secrets[device.IdentitySlot.ActiveVersion]
}

// A caller can supply slot serials. Check ownership on the certificate itself.
// Legacy bindings can have a different CN, and older versions lose their
// attachment on renewal, so use the CN only when there is no attached device.
func certificateBelongsToDevice(crt *models.Certificate, deviceID string) bool {
	if deviceID == "" || crt.IsCA || (crt.Certificate != nil && crt.Certificate.IsCA) {
		return false
	}
	// A null or malformed device_id is not a legacy record with no device_id.
	var attached map[string]any
	found, err := helpers.GetMetadataToStruct(crt.Metadata, models.DMSAttachedToDeviceKey, &attached)
	if err != nil || (found && attached == nil) {
		return false
	}
	if owner, present := attached["device_id"]; present && owner != "" {
		return owner == deviceID
	}
	return crt.Subject.CommonName == deviceID
}

func (svc DeviceManagerServiceBackend) revokeCertificateForGood(ctx context.Context, lFunc *logrus.Entry, deviceID, certSN string) error {
	if certSN == "" {
		return nil
	}

	crt, err := svc.caClient.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: certSN,
	})
	if errors.Is(err, errs.ErrCertificateNotFound) {
		lFunc.Warnf("identity certificate %s of device %s not found, nothing to revoke", certSN, deviceID)
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not read identity certificate %s of device %s: %w", certSN, deviceID, err)
	}

	onHold := crt.Status == models.StatusRevoked && crt.RevocationReason == ocsp.CertificateHold
	if crt.Status != models.StatusActive && !onHold {
		return nil
	}
	if !certificateBelongsToDevice(crt, deviceID) {
		lFunc.Errorf("cannot decommission device %q: identity certificate %q cannot be verified as owned by the device; verify its ownership", deviceID, certSN)
		return errs.ErrDeviceInvalidStatus
	}

	_, err = svc.caClient.UpdateCertificateStatus(ctx, services.UpdateCertificateStatusInput{
		SerialNumber:     certSN,
		NewStatus:        models.StatusRevoked,
		RevocationReason: ocsp.CessationOfOperation,
	})
	if err != nil {
		return fmt.Errorf("could not revoke identity certificate %s of device %s: %w", certSN, deviceID, err)
	}
	return nil
}

func (svc DeviceManagerServiceBackend) UpdateDeviceMetadata(ctx context.Context, input services.UpdateDeviceMetadataInput) (*models.Device, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateDeviceMetadata struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("checking if device '%s' exists", input.ID)
	exists, device, err := svc.devicesStorage.SelectExists(ctx, input.ID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if device '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	}

	if !exists {
		lFunc.Errorf("device %s can not be found in storage engine", input.ID)
		return nil, errs.ErrDeviceNotFound
	}

	updatedMetadata, err := chelpers.ApplyPatches[map[string]any](device.Metadata, input.Patches)
	if err != nil {
		lFunc.Errorf("failed to apply patches to metadata for Device '%s': %v", input.ID, err)
		return nil, err
	}

	lFunc.Debugf("updating %s device metadata", input.ID)
	device, err = svc.devicesStorage.UpdateMetadata(ctx, input.ID, *updatedMetadata)
	if err != nil {
		return nil, err
	}

	return device, nil

}

func (svc DeviceManagerServiceBackend) UpdateDeviceIdentitySlot(ctx context.Context, input services.UpdateDeviceIdentitySlotInput) (*models.Device, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}
	lFunc.Debugf("checking if device '%s' exists", input.ID)
	exists, device, err := svc.devicesStorage.SelectExists(ctx, input.ID)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if device '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	} else if !exists {
		lFunc.Errorf("device %s can not be found in storage engine", input.ID)
		return nil, errs.ErrDeviceNotFound
	}

	if device.Status == models.DeviceDecommissioned {
		lFunc.Errorf("cannot update identity slot of device %s: device is decommissioned", input.ID)
		return nil, errs.ErrDeviceInvalidStatus
	}

	newSlot := input.Slot
	oldSlotStatus := models.SlotStatus("")
	slotStatusChanged := false
	if device.IdentitySlot != nil {
		oldSlotStatus = device.IdentitySlot.Status
		slotStatusChanged = newSlot.Status != oldSlotStatus
	}

	var newDevStatus models.DeviceStatus
	switch input.Slot.Status {
	case models.SlotRevoke:
		sn := activeIdentitySerial(device)
		if sn == "" {
			return nil, errs.ErrDeviceInvalidStatus
		}
		crt, err := svc.caClient.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
			SerialNumber: sn,
		})
		if errors.Is(err, errs.ErrCertificateNotFound) {
			return nil, errs.ErrDeviceInvalidStatus
		}
		if err != nil {
			lFunc.Errorf("could not get identity slot for device %s: %s", input.ID, err)
			return nil, err
		}

		if !certificateBelongsToDevice(crt, device.ID) {
			lFunc.Warnf("cannot revoke certificate %q through device %q with unverified ownership", sn, device.ID)
			return nil, errs.ErrDeviceInvalidStatus
		}

		// A certificate on hold stays as it is with SyncCertificateStatus (the slot only follows it). Otherwise an
		// operator that revokes it revokes it for good: changing the reason also removes the mark that releasing its
		// CA looks for, so the release does not reinstate the device.
		onHold := crt.Status == models.StatusRevoked && crt.RevocationReason == ocsp.CertificateHold
		if crt.Status != models.StatusRevoked || (onHold && !input.SyncCertificateStatus) {
			_, err = svc.caClient.UpdateCertificateStatus(ctx, services.UpdateCertificateStatusInput{
				SerialNumber:     sn,
				NewStatus:        models.StatusRevoked,
				RevocationReason: ocsp.Unspecified,
			})
			if err != nil {
				lFunc.Errorf("could not revoke identity slot for device %s: %s", input.ID, err)
				return nil, err
			}

		}
		newDevStatus = models.DeviceRevoked
	case models.SlotActive:
		newDevStatus = models.DeviceActive
	case models.SlotRenewalWindow:
		newDevStatus = models.DeviceRenewalWindow
	case models.SlotAboutToExpire:
		newDevStatus = models.DeviceAboutToExpire
	case models.SlotExpired:
		newDevStatus = models.DeviceExpired
	}

	// Determine if this is a first-time provisioning or a re-provisioning
	isFirstProvisioning := device.IdentitySlot == nil

	device.IdentitySlot = &newSlot

	lFunc.Debugf("updating %s device identity slot. New device status %s. ID slot status %s", input.ID, device.Status, device.IdentitySlot.Status)
	device, err = svc.devicesStorage.UpdateIdentitySlot(ctx, input.ID, device.IdentitySlot)
	if err != nil {
		return nil, err
	}

	// Persist provisioning event (best-effort: identity slot is already committed).
	now := time.Now()
	if isFirstProvisioning {
		if eventErr := svc.persistDeviceEvent(ctx, device.ID, now, models.DeviceEvent{
			EventType:         models.DeviceEventTypeProvisioned,
			EventDescriptions: fmt.Sprintf("Identity slot provisioned with status '%s'", newSlot.Status),
		}); eventErr != nil {
			lFunc.Errorf("could not persist provisioning event for device %s (slot change still applied): %s", input.ID, eventErr)
		}
	} else if slotStatusChanged {
		if eventErr := svc.persistDeviceEvent(ctx, device.ID, now, models.DeviceEvent{
			EventType:         models.DeviceEventTypeReProvisioned,
			EventDescriptions: fmt.Sprintf("Identity Slot Status updated from '%s' to '%s'", oldSlotStatus, newSlot.Status),
		}); eventErr != nil {
			lFunc.Errorf("could not persist re-provisioning event for device %s (slot change still applied): %s", input.ID, eventErr)
		}
	}

	if device.Status != newDevStatus {
		device, err = svc.service.UpdateDeviceStatus(ctx, services.UpdateDeviceStatusInput{
			ID:        device.ID,
			NewStatus: newDevStatus,
		})
		if err != nil {
			lFunc.Errorf("could not update device %s status to %s: %s", input.ID, newDevStatus, err)
			return nil, err
		}
	}

	return device, nil
}

func (svc DeviceManagerServiceBackend) DeleteDevice(ctx context.Context, input services.DeleteDeviceInput) error {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return errs.ErrValidateBadRequest
	}

	id := input.ID
	lFunc.Debugf("checking if device '%s' exists", id)
	exists, device, err := svc.devicesStorage.SelectExists(ctx, id)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if device '%s' exists in storage engine: %s", id, err)
		return err
	} else if !exists {
		lFunc.Errorf("device '%s' does not exist in storage engine", id)
		return errs.ErrDeviceNotFound
	}

	// Only allow deletion of decommissioned devices
	if device.Status != models.DeviceDecommissioned {
		lFunc.Errorf("cannot delete device '%s': device must be decommissioned first. Current status: %s", id, device.Status)
		return errs.ErrDeviceInvalidStatus
	}

	lFunc.Debugf("deleting device '%s'", id)
	// device_events rows are removed by the ON DELETE CASCADE FK on device_events.device_id.
	err = svc.devicesStorage.Delete(ctx, id)
	if err != nil {
		lFunc.Errorf("something went wrong while deleting device '%s' from storage engine: %s", id, err)
		return err
	}

	lFunc.Infof("device '%s' deleted successfully", id)
	return nil
}

// ============================================================================
// Device Group Operations
// ============================================================================

func (svc DeviceManagerServiceBackend) CreateDeviceGroup(ctx context.Context, input services.CreateDeviceGroupInput) (*models.DeviceGroup, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Validate criteria fields
	if err := svc.validateCriteriaFields(lFunc, input.Criteria); err != nil {
		return nil, err
	}

	// The storage engine also reports a duplicate as ErrDeviceGroupAlreadyExists, which covers concurrent creates.
	if exists, _, err := svc.devicesStorage.DeviceGroups().SelectByID(ctx, input.ID); err != nil {
		lFunc.Errorf("could not check if device group '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	} else if exists {
		lFunc.Errorf("device group '%s' already exists in storage engine", input.ID)
		return nil, errs.ErrDeviceGroupAlreadyExists
	}

	// Validate parent reference
	if err := svc.validateParentReference(ctx, lFunc, input.ID, input.ParentID); err != nil {
		return nil, err
	}

	// Convert criteria to model format
	criteria := convertInputCriteria(input.Criteria)

	now := time.Now()
	group := &models.DeviceGroup{
		ID:          input.ID,
		Name:        input.Name,
		Description: input.Description,
		ParentID:    input.ParentID,
		Criteria:    criteria,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	lFunc.Debugf("creating device group '%s'", input.ID)
	group, err = svc.devicesStorage.DeviceGroups().Insert(ctx, group)
	if err != nil {
		lFunc.Errorf("could not insert device group '%s' in storage engine: %s", input.ID, err)
		return nil, err
	}

	lFunc.Infof("device group '%s' created successfully", input.ID)

	// Enrich with ancestor criteria
	if err := svc.enrichGroupWithAncestorCriteria(ctx, lFunc, group); err != nil {
		return nil, err
	}

	return group, nil
}

func (svc DeviceManagerServiceBackend) UpdateDeviceGroup(ctx context.Context, input services.UpdateDeviceGroupInput) (*models.DeviceGroup, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Verify group exists
	group, err := svc.verifyGroupExists(ctx, lFunc, input.ID)
	if err != nil {
		return nil, err
	}

	// Update fields if provided
	if input.Name != "" {
		group.Name = input.Name
	}
	if input.Description != "" {
		group.Description = input.Description
	}

	// Update ParentID if provided
	if input.ParentID != nil {
		if err := svc.validateParentReference(ctx, lFunc, input.ID, input.ParentID); err != nil {
			return nil, err
		}
		group.ParentID = input.ParentID
	}

	// Update Criteria if provided
	if len(input.Criteria) > 0 {
		if err := svc.validateCriteriaFields(lFunc, input.Criteria); err != nil {
			return nil, err
		}
		group.Criteria = convertInputCriteria(input.Criteria)
	}

	group.UpdatedAt = time.Now()

	lFunc.Debugf("updating device group '%s'", input.ID)
	group, err = svc.devicesStorage.DeviceGroups().Update(ctx, group)
	if err != nil {
		lFunc.Errorf("could not update device group '%s' in storage engine: %s", input.ID, err)
		return nil, err
	}

	lFunc.Infof("device group '%s' updated successfully", input.ID)

	// Enrich with ancestor criteria
	if err := svc.enrichGroupWithAncestorCriteria(ctx, lFunc, group); err != nil {
		return nil, err
	}

	return group, nil
}

func (svc DeviceManagerServiceBackend) DeleteDeviceGroup(ctx context.Context, input services.DeleteDeviceGroupInput) error {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return errs.ErrValidateBadRequest
	}

	// Verify group exists
	if _, err := svc.verifyGroupExists(ctx, lFunc, input.ID); err != nil {
		return err
	}

	lFunc.Debugf("deleting device group '%s'", input.ID)
	err = svc.devicesStorage.DeviceGroups().Delete(ctx, input.ID)
	if err != nil {
		lFunc.Errorf("could not delete device group '%s' from storage engine: %s", input.ID, err)
		return err
	}

	lFunc.Infof("device group '%s' deleted successfully", input.ID)
	return nil
}

func (svc DeviceManagerServiceBackend) GetDeviceGroupByID(ctx context.Context, input services.GetDeviceGroupByIDInput) (*models.DeviceGroup, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Get device group
	lFunc.Debugf("getting device group '%s'", input.ID)
	group, err := svc.verifyGroupExists(ctx, lFunc, input.ID)
	if err != nil {
		return nil, err
	}

	// Enrich with ancestor criteria
	if err := svc.enrichGroupWithAncestorCriteria(ctx, lFunc, group); err != nil {
		return nil, err
	}

	return group, nil
}

func (svc DeviceManagerServiceBackend) GetDeviceGroups(ctx context.Context, input services.GetDeviceGroupsInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Debugf("getting all device groups")
	return svc.devicesStorage.DeviceGroups().SelectAll(ctx, storage.StorageListRequest[models.DeviceGroup]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
}

func (svc DeviceManagerServiceBackend) GetDevicesByGroup(ctx context.Context, input services.GetDevicesByGroupInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return "", errs.ErrValidateBadRequest
	}

	// Verify group exists
	lFunc.Debugf("fetching device group '%s'", input.GroupID)
	if _, err := svc.verifyGroupExists(ctx, lFunc, input.GroupID); err != nil {
		return "", err
	}

	// Get the parent chain (ancestors) including the group itself
	lFunc.Debugf("resolving hierarchy for device group '%s'", input.GroupID)
	ancestors, err := svc.devicesStorage.DeviceGroups().SelectAncestors(ctx, input.GroupID)
	if err != nil {
		lFunc.Errorf("could not get ancestors for device group '%s': %s", input.GroupID, err)
		return "", err
	}

	// Compose merged filters from all groups' criteria
	composedFilters := svc.composeFiltersFromHierarchy(ancestors, input.QueryParameters)

	// Call existing GetDevices with composed filters
	lFunc.Debugf("fetching devices for group '%s' with %d composed filters", input.GroupID, len(composedFilters.Filters))
	return svc.service.GetDevices(ctx, services.GetDevicesInput{
		ListInput: resources.ListInput[models.Device]{
			ExhaustiveRun:   input.ExhaustiveRun,
			ApplyFunc:       input.ApplyFunc,
			QueryParameters: composedFilters,
		},
	})
}

func (svc DeviceManagerServiceBackend) GetDeviceGroupStats(ctx context.Context, input services.GetDeviceGroupStatsInput) (*models.DevicesStats, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := deviceValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Verify group exists
	lFunc.Debugf("fetching device group '%s'", input.GroupID)
	if _, err := svc.verifyGroupExists(ctx, lFunc, input.GroupID); err != nil {
		return nil, err
	}

	// Get the parent chain (ancestors) including the group itself
	lFunc.Debugf("resolving hierarchy for device group '%s'", input.GroupID)
	ancestors, err := svc.devicesStorage.DeviceGroups().SelectAncestors(ctx, input.GroupID)
	if err != nil {
		lFunc.Errorf("could not get ancestors for device group '%s': %s", input.GroupID, err)
		return nil, err
	}

	// Compose merged filters from all groups' criteria
	composedFilters := svc.composeFiltersFromHierarchy(ancestors, nil)

	// Call existing GetDevicesStats with composed filters
	lFunc.Debugf("calculating stats for group '%s' with %d composed filters", input.GroupID, len(composedFilters.Filters))
	return svc.service.GetDevicesStats(ctx, services.GetDevicesStatsInput{
		QueryParameters: composedFilters,
	})
}

// ============================================================================
// Helper Functions
// ============================================================================

// validateNoCircularReference checks if setting parentID would create a circular reference
func (svc DeviceManagerServiceBackend) validateNoCircularReference(ctx context.Context, groupID string, parentID string) error {
	// Cannot set self as parent
	if groupID == parentID {
		return errs.ErrDeviceGroupCircularReference
	}

	// Check if the proposed parent is a descendant of this group
	// by checking if groupID appears in the ancestor chain of parentID
	ancestors, err := svc.devicesStorage.DeviceGroups().SelectAncestors(ctx, parentID)
	if err != nil {
		return err
	}

	for _, ancestor := range ancestors {
		if ancestor.ID == groupID {
			return errs.ErrDeviceGroupCircularReference
		}
	}

	return nil
}

// composeFiltersFromHierarchy merges all criteria from ancestor groups
// The result is an implicit AND of all filters in the hierarchy
func (svc DeviceManagerServiceBackend) composeFiltersFromHierarchy(ancestors []*models.DeviceGroup, baseParams *resources.QueryParameters) *resources.QueryParameters {
	// Start with base parameters or create new
	var composedParams *resources.QueryParameters
	if baseParams != nil {
		// Create a copy to avoid modifying the input
		composedParams = &resources.QueryParameters{
			Sort:         baseParams.Sort,
			PageSize:     baseParams.PageSize,
			NextBookmark: baseParams.NextBookmark,
			Filters:      make([]resources.FilterOption, len(baseParams.Filters)),
		}
		copy(composedParams.Filters, baseParams.Filters)
	} else {
		composedParams = &resources.QueryParameters{
			Filters: make([]resources.FilterOption, 0),
		}
	}

	// Append all criteria from ancestors (root to leaf order)
	for _, group := range ancestors {
		for _, criterion := range group.Criteria {
			composedParams.Filters = append(composedParams.Filters, resources.FilterOption{
				Field:           criterion.Field,
				FilterOperation: resources.FilterOperation(criterion.FilterOperation),
				Value:           criterion.Value,
			})
		}
	}

	return composedParams
}

// validateCriteriaFields validates that all criteria fields are valid DeviceFilterableFields
func (svc DeviceManagerServiceBackend) validateCriteriaFields(lFunc *logrus.Entry, criteria []models.DeviceGroupFilterOption) error {
	for _, criterion := range criteria {
		if _, exists := resources.DeviceFilterableFields[criterion.Field]; !exists {
			lFunc.Errorf("invalid filter field '%s' in criteria. Must be a valid DeviceFilterableField", criterion.Field)
			return errs.ErrValidateBadRequest
		}
	}
	return nil
}

// convertInputCriteria converts input criteria to models.DeviceGroupFilterOption (currently a no-op as types match)
func convertInputCriteria(criteria []models.DeviceGroupFilterOption) []models.DeviceGroupFilterOption {
	// Since input already uses models.DeviceGroupFilterOption, just return a copy
	result := make([]models.DeviceGroupFilterOption, len(criteria))
	copy(result, criteria)
	return result
}

// verifyGroupExists checks if a device group exists and returns it
func (svc DeviceManagerServiceBackend) verifyGroupExists(ctx context.Context, lFunc *logrus.Entry, groupID string) (*models.DeviceGroup, error) {
	lFunc.Debugf("checking if device group '%s' exists", groupID)
	exists, group, err := svc.devicesStorage.DeviceGroups().SelectByID(ctx, groupID)
	if err != nil {
		lFunc.Errorf("could not verify device group existence: %s", err)
		return nil, err
	}
	if !exists {
		lFunc.Errorf("device group '%s' does not exist", groupID)
		return nil, errs.ErrDeviceGroupNotFound
	}
	return group, nil
}

// validateParentReference validates parent ID and checks for circular references
func (svc DeviceManagerServiceBackend) validateParentReference(ctx context.Context, lFunc *logrus.Entry, groupID string, parentID *string) error {
	if parentID == nil {
		return nil
	}

	// Check for self-reference
	if *parentID == groupID {
		lFunc.Errorf("device group cannot be its own parent")
		return errs.ErrDeviceGroupCircularReference
	}

	// Verify parent exists
	exists, _, err := svc.devicesStorage.DeviceGroups().SelectByID(ctx, *parentID)
	if err != nil {
		lFunc.Errorf("could not verify parent group existence: %s", err)
		return err
	}
	if !exists {
		lFunc.Errorf("parent group with ID '%s' does not exist", *parentID)
		return errs.ErrDeviceGroupNotFound
	}

	// Check for circular parent references in the hierarchy
	err = svc.validateNoCircularReference(ctx, groupID, *parentID)
	if err != nil {
		lFunc.Errorf("circular reference validation failed: %s", err)
		return err
	}

	return nil
}

// enrichGroupWithAncestorCriteria fetches ancestors and composes criteria with inheritance
func (svc DeviceManagerServiceBackend) enrichGroupWithAncestorCriteria(ctx context.Context, lFunc *logrus.Entry, group *models.DeviceGroup) error {
	// Store the count of this group's own criteria before composing with ancestors
	ownCriteriaCount := len(group.Criteria)

	// Get all ancestors to include parent filters in response
	lFunc.Debugf("fetching ancestors for device group '%s'", group.ID)
	ancestors, err := svc.devicesStorage.DeviceGroups().SelectAncestors(ctx, group.ID)
	if err != nil {
		lFunc.Errorf("could not get ancestors for device group '%s': %s", group.ID, err)
		return err
	}

	// Separate own criteria from ancestor criteria
	ownCriteria := group.Criteria
	inheritedCriteria := make([]models.DeviceGroupFilterOption, 0)

	// Collect criteria from all ancestors except the current group
	for _, ancestor := range ancestors {
		if ancestor.ID != group.ID {
			inheritedCriteria = append(inheritedCriteria, ancestor.Criteria...)
		}
	}

	// Compose: inherited first, then own
	allCriteria := make([]models.DeviceGroupFilterOption, 0, len(inheritedCriteria)+len(ownCriteria))
	allCriteria = append(allCriteria, inheritedCriteria...)
	allCriteria = append(allCriteria, ownCriteria...)

	// Set the composed criteria and track the own criteria count
	group.Criteria = allCriteria
	group.OwnCriteriaCount = ownCriteriaCount

	return nil
}
