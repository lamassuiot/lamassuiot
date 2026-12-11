package postgres

import (
	"context"
	"errors"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

type PostgresDeviceManagerStore struct {
	db               *gorm.DB
	querier          *DBQuerier[models.Device]
	deviceGroupsRepo storage.DeviceGroupsRepo
	deviceEventsRepo storage.DeviceEventsRepo
}

func NewDeviceManagerRepository(logger *logrus.Entry, db *gorm.DB) (storage.DeviceManagerRepo, error) {
	querier, err := TableQuery(logger, db, "devices", "id", models.Device{})
	if err != nil {
		return nil, err
	}

	// Create device groups repository
	deviceGroupsRepo, err := NewDeviceGroupsRepository(logger, db)
	if err != nil {
		return nil, err
	}

	deviceEventsRepo, err := NewDeviceEventsRepository(logger, db)
	if err != nil {
		return nil, err
	}

	return &PostgresDeviceManagerStore{
		db:               db,
		querier:          querier,
		deviceGroupsRepo: deviceGroupsRepo,
		deviceEventsRepo: deviceEventsRepo,
	}, nil
}

func (db *PostgresDeviceManagerStore) Count(ctx context.Context, queryParams *resources.QueryParameters) (int, error) {
	filters := []resources.FilterOption{}
	if queryParams != nil {
		filters = queryParams.Filters
	}
	return db.querier.CountFiltered(ctx, filters, []GormExtraOps{})
}

func (db *PostgresDeviceManagerStore) SelectAll(ctx context.Context, exhaustiveRun bool, applyFunc func(models.Device), queryParams *resources.QueryParameters, extraOpts map[string]any) (string, error) {
	return db.querier.SelectAll(ctx, queryParams, []GormExtraOps{}, exhaustiveRun, applyFunc)
}

func (db *PostgresDeviceManagerStore) SelectByDMS(ctx context.Context, dmsID string, exhaustiveRun bool, applyFunc func(models.Device), queryParams *resources.QueryParameters, extraOpts map[string]any) (string, error) {
	opts := []GormExtraOps{
		{Query: "dms_owner = ?", AdditionalWhere: []any{dmsID}},
	}
	return db.querier.SelectAll(ctx, queryParams, opts, exhaustiveRun, applyFunc)
}

func (db *PostgresDeviceManagerStore) SelectExists(ctx context.Context, ID string) (bool, *models.Device, error) {
	return db.querier.SelectExists(ctx, ID, nil)
}

func (db *PostgresDeviceManagerStore) Update(ctx context.Context, device *models.Device) (*models.Device, error) {
	return db.querier.Update(ctx, device, device.ID)
}

func (db *PostgresDeviceManagerStore) Insert(ctx context.Context, device *models.Device) (*models.Device, error) {
	inserted, err := db.querier.Insert(ctx, device, device.ID)
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return nil, errs.ErrDeviceAlreadyExists
	}
	return inserted, err
}

func (db *PostgresDeviceManagerStore) Delete(ctx context.Context, ID string) error {
	return db.querier.Delete(ctx, ID)
}

func (db *PostgresDeviceManagerStore) DeviceGroups() storage.DeviceGroupsRepo {
	return db.deviceGroupsRepo
}

func (db *PostgresDeviceManagerStore) DeviceEvents() storage.DeviceEventsRepo {
	return db.deviceEventsRepo
}
