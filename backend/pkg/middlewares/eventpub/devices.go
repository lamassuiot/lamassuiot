package eventpub

import (
	"context"
	"fmt"

	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type deviceEventPublisher struct {
	next       services.DeviceManagerService
	eventMWPub coreeventpub.ICloudEventPublisher
}

func NewDeviceEventPublisher(eventMWPub coreeventpub.ICloudEventPublisher) lservices.DeviceMiddleware {
	return func(next services.DeviceManagerService) services.DeviceManagerService {
		return &deviceEventPublisher{
			next:       next,
			eventMWPub: coreeventpub.NewEventPublisherWithSourceMiddleware(eventMWPub, models.DeviceManagerSource),
		}
	}
}

func (mw *deviceEventPublisher) GetDevicesStats(ctx context.Context, input services.GetDevicesStatsInput) (*models.DevicesStats, error) {
	return mw.next.GetDevicesStats(ctx, input)
}

func (mw *deviceEventPublisher) CreateDevice(ctx context.Context, input services.CreateDeviceInput) (output *models.Device, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventCreateDeviceKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceSubject(input.ID))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.next.CreateDevice(ctx, input)
}

func (mw *deviceEventPublisher) GetDeviceByID(ctx context.Context, input services.GetDeviceByIDInput) (*models.Device, error) {
	return mw.next.GetDeviceByID(ctx, input)
}

func (mw *deviceEventPublisher) GetDeviceEvents(ctx context.Context, input services.GetDeviceEventsInput) (string, error) {
	return mw.next.GetDeviceEvents(ctx, input)
}

func (mw *deviceEventPublisher) CreateDeviceEvent(ctx context.Context, input services.CreateDeviceEventInput) (*models.DeviceEvent, error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventCreateDeviceEventKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceEventSubject(input.DeviceID))

	output, err := mw.next.CreateDeviceEvent(ctx, input)
	if err == nil {
		mw.eventMWPub.PublishCloudEvent(ctx, output)
	}
	return output, err
}

func (mw *deviceEventPublisher) GetDevices(ctx context.Context, input services.GetDevicesInput) (string, error) {
	return mw.next.GetDevices(ctx, input)
}

func (mw *deviceEventPublisher) GetDeviceByDMS(ctx context.Context, input services.GetDevicesByDMSInput) (string, error) {
	return mw.next.GetDeviceByDMS(ctx, input)
}

func (mw *deviceEventPublisher) UpdateDeviceStatus(ctx context.Context, input services.UpdateDeviceStatusInput) (output *models.Device, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateDeviceStatusKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceSubject(input.ID))

	prev, err := mw.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Device %s: %w", input.ID, err)
	}

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.Device]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.next.UpdateDeviceStatus(ctx, input)
}

func (mw *deviceEventPublisher) UpdateDeviceIdentitySlot(ctx context.Context, input services.UpdateDeviceIdentitySlotInput) (output *models.Device, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateDeviceIDSlotKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceSubject(input.ID))

	prev, err := mw.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Device %s: %w", input.ID, err)
	}
	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.Device]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.next.UpdateDeviceIdentitySlot(ctx, input)
}

func (mw *deviceEventPublisher) UpdateDeviceMetadata(ctx context.Context, input services.UpdateDeviceMetadataInput) (output *models.Device, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateDeviceMetadataKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceSubject(input.ID))

	prev, err := mw.GetDeviceByID(ctx, services.GetDeviceByIDInput{
		ID: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Device %s: %w", input.ID, err)
	}

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.Device]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.next.UpdateDeviceMetadata(ctx, input)
}

func (mw *deviceEventPublisher) DeleteDevice(ctx context.Context, input services.DeleteDeviceInput) (err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventDeleteDeviceKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceSubject(input.ID))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, input)
		}
	}()
	return mw.next.DeleteDevice(ctx, input)
}

// ============================================================================
// Device Group Operations
// ============================================================================

func (mw *deviceEventPublisher) CreateDeviceGroup(ctx context.Context, input services.CreateDeviceGroupInput) (output *models.DeviceGroup, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventCreateDeviceGroupKey)

	defer func() {
		if err == nil {
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceGroupSubject(output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.next.CreateDeviceGroup(ctx, input)
}

func (mw *deviceEventPublisher) UpdateDeviceGroup(ctx context.Context, input services.UpdateDeviceGroupInput) (output *models.DeviceGroup, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateDeviceGroupKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceGroupSubject(input.ID))

	prev, err := mw.GetDeviceGroupByID(ctx, services.GetDeviceGroupByIDInput{
		ID: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get DeviceGroup %s: %w", input.ID, err)
	}

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.DeviceGroup]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.next.UpdateDeviceGroup(ctx, input)
}

func (mw *deviceEventPublisher) DeleteDeviceGroup(ctx context.Context, input services.DeleteDeviceGroupInput) (err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventDeleteDeviceGroupKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.DeviceGroupSubject(input.ID))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, input)
		}
	}()
	return mw.next.DeleteDeviceGroup(ctx, input)
}

func (mw *deviceEventPublisher) GetDeviceGroupByID(ctx context.Context, input services.GetDeviceGroupByIDInput) (*models.DeviceGroup, error) {
	return mw.next.GetDeviceGroupByID(ctx, input)
}

func (mw *deviceEventPublisher) GetDeviceGroups(ctx context.Context, input services.GetDeviceGroupsInput) (string, error) {
	return mw.next.GetDeviceGroups(ctx, input)
}

func (mw *deviceEventPublisher) GetDevicesByGroup(ctx context.Context, input services.GetDevicesByGroupInput) (string, error) {
	return mw.next.GetDevicesByGroup(ctx, input)
}

func (mw *deviceEventPublisher) GetDeviceGroupStats(ctx context.Context, input services.GetDeviceGroupStatsInput) (*models.DevicesStats, error) {
	return mw.next.GetDeviceGroupStats(ctx, input)
}
