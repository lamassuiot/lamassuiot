package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	postgrestest "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/test"
	"github.com/stretchr/testify/require"
)

// The services check that an ID is free before inserting, but two concurrent creates can both pass
// that check. The repositories must then report the duplicate as the domain error, not as
// gorm.ErrDuplicatedKey, so that the API answers 409.
func TestInsertDuplicateIDReturnsAlreadyExists(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "duplicate-insert")
	_, suite := postgrestest.BeforeSuite([]string{DEVICE_SCHEMA, DMS_SCHEMA}, false)
	t.Cleanup(suite.AfterSuite)
	require.NoError(t, suite.BeforeEach())

	devDB := suite.DB[DEVICE_SCHEMA]
	dmsDB := suite.DB[DMS_SCHEMA]
	NewMigrator(logger, devDB).MigrateToLatest()
	NewMigrator(logger, dmsDB).MigrateToLatest()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("device", func(t *testing.T) {
		repo, err := NewDeviceManagerRepository(logger, devDB)
		require.NoError(t, err)
		device := &models.Device{
			ID:                "duplicated-device",
			Status:            models.DeviceNoIdentity,
			Tags:              []string{},
			Metadata:          map[string]any{},
			ExtraSlots:        map[string]*models.Slot[any]{},
			CreationTimestamp: time.Now(),
		}
		_, err = repo.Insert(ctx, device)
		require.NoError(t, err)

		_, err = repo.Insert(ctx, device)
		require.ErrorIs(t, err, errs.ErrDeviceAlreadyExists)
	})

	t.Run("device group", func(t *testing.T) {
		repo, err := NewDeviceGroupsRepository(logger, devDB)
		require.NoError(t, err)
		group := &models.DeviceGroup{
			ID:       "b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12",
			Name:     "Duplicated Group",
			Criteria: []models.DeviceGroupFilterOption{},
		}
		_, err = repo.Insert(ctx, group)
		require.NoError(t, err)

		_, err = repo.Insert(ctx, group)
		require.ErrorIs(t, err, errs.ErrDeviceGroupAlreadyExists)
	})

	t.Run("DMS", func(t *testing.T) {
		repo, err := NewDMSManagerRepository(logger, dmsDB)
		require.NoError(t, err)
		dms := &models.DMS{
			ID:           "duplicated-dms",
			Name:         "Duplicated DMS",
			Metadata:     map[string]any{},
			CreationDate: time.Now(),
		}
		_, err = repo.Insert(ctx, dms)
		require.NoError(t, err)

		_, err = repo.Insert(ctx, dms)
		require.ErrorIs(t, err, errs.ErrDMSAlreadyExists)
	})
}
