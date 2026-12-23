package postgrestest

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	postgres "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestControlPlaneTenantStore(t *testing.T) {
	cfg, suite := BeforeSuite([]string{postgres.CONTROLPLANE_SCHEMA}, false)
	defer suite.AfterSuite()

	logger := helpers.SetupLogger(config.Info, "PostgreSQL", "Test")
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.CONTROLPLANE_SCHEMA))

	db := suite.DB[postgres.CONTROLPLANE_SCHEMA]
	store, err := postgres.NewControlPlaneTenantRepository(logger, db)
	require.NoError(t, err)
	ctx := context.Background()

	require.NoError(t, db.Exec(`INSERT INTO organizations (id, name) VALUES ('org-b', 'Org B')`).Error)
	require.NoError(t, db.Exec(`INSERT INTO tenants (id, organization_id, instance_id, name, status, isolation_mode) VALUES
		('tenant-active', 'org-b', '00000000-0000-0000-0000-000000000003', 'Active', 'ACTIVE', 'POOLED'),
		('tenant-suspended', 'org-b', '00000000-0000-0000-0000-000000000003', 'Suspended', 'SUSPENDED', 'POOLED')`).Error)
	require.NoError(t, db.Exec(`INSERT INTO tenants (id, organization_id, instance_id, name, status, isolation_mode, deleted_at) VALUES
		('tenant-deleted', 'org-b', '00000000-0000-0000-0000-000000000003', 'Deleted', 'DELETED', 'POOLED', now())`).Error)

	t.Run("lists only active tenants", func(t *testing.T) {
		tenants, err := store.ListActiveTenants(ctx)
		require.NoError(t, err)

		ids := []string{}
		for _, tenant := range tenants {
			ids = append(ids, tenant.ID)
		}
		assert.ElementsMatch(t, []string{models.DefaultTenantID, "tenant-active"}, ids)
	})

	t.Run("gets only active tenants", func(t *testing.T) {
		tenant, err := store.GetActiveTenant(ctx, "tenant-active")
		require.NoError(t, err)
		assert.Equal(t, "tenant-active", tenant.ID)

		for _, tenantID := range []string{"tenant-suspended", "tenant-deleted", "tenant-unknown"} {
			_, err := store.GetActiveTenant(ctx, tenantID)
			assert.ErrorIs(t, err, errs.ErrTenantNotFound, tenantID)
		}
	})

	listTenantIDs := func(t *testing.T, params *resources.QueryParameters) []string {
		ids := []string{}
		_, err := store.SelectAll(ctx, storage.StorageListRequest[models.Tenant]{
			ExhaustiveRun: true,
			ApplyFunc:     func(tenant models.Tenant) { ids = append(ids, tenant.ID) },
			QueryParams:   params,
		})
		require.NoError(t, err)
		return ids
	}

	t.Run("lists tenants in every status", func(t *testing.T) {
		ids := listTenantIDs(t, &resources.QueryParameters{})
		assert.ElementsMatch(t, []string{models.DefaultTenantID, "tenant-active", "tenant-suspended", "tenant-deleted"}, ids)
	})

	t.Run("filters tenants by status", func(t *testing.T) {
		ids := listTenantIDs(t, &resources.QueryParameters{Filters: []resources.FilterOption{{
			Field:           "status",
			FilterOperation: resources.EnumEqual,
			Value:           string(models.TenantSuspended),
		}}})
		assert.Equal(t, []string{"tenant-suspended"}, ids)
	})

	t.Run("selects tenants by id", func(t *testing.T) {
		exists, tenant, err := store.SelectByID(ctx, "tenant-suspended")
		require.NoError(t, err)
		require.True(t, exists)
		assert.Equal(t, models.TenantSuspended, tenant.Status)

		exists, _, err = store.SelectByID(ctx, "tenant-unknown")
		require.NoError(t, err)
		assert.False(t, exists)
	})

	newTenant := func(id, organizationID, name string) *models.Tenant {
		return &models.Tenant{
			ID:             id,
			OrganizationID: organizationID,
			InstanceID:     models.DefaultInstanceID,
			Name:           name,
			Description:    "Created by the test",
			Status:         models.TenantActive,
			IsolationMode:  models.IsolationPooled,
		}
	}

	t.Run("inserts a tenant", func(t *testing.T) {
		_, err := store.Insert(ctx, newTenant("tenant-new", "org-b", "New"))
		require.NoError(t, err)

		exists, tenant, err := store.SelectByID(ctx, "tenant-new")
		require.NoError(t, err)
		require.True(t, exists)
		assert.Equal(t, "Created by the test", tenant.Description)
		assert.False(t, tenant.CreatedAt.IsZero())
		assert.False(t, tenant.UpdatedAt.IsZero())
	})

	t.Run("rejects a tenant of an unknown organization", func(t *testing.T) {
		_, err := store.Insert(ctx, newTenant("tenant-orphan", "org-unknown", "Orphan"))
		assert.ErrorIs(t, err, errs.ErrOrganizationNotFound)
	})

	t.Run("rejects a tenant of an unknown instance", func(t *testing.T) {
		tenant := newTenant("tenant-lost", "org-b", "Lost")
		tenant.InstanceID = "instance-unknown"
		_, err := store.Insert(ctx, tenant)
		assert.ErrorIs(t, err, errs.ErrInstanceNotFound)
	})

	t.Run("rejects a duplicated tenant", func(t *testing.T) {
		_, err := store.Insert(ctx, newTenant("tenant-active", "org-b", "Other name"))
		assert.ErrorIs(t, err, errs.ErrTenantAlreadyExists, "same id")

		_, err = store.Insert(ctx, newTenant("tenant-same-name", "org-b", "Active"))
		assert.ErrorIs(t, err, errs.ErrTenantAlreadyExists, "same name in the organization")
	})

	t.Run("updates name and description and refreshes updated_at", func(t *testing.T) {
		_, previous, err := store.SelectByID(ctx, "tenant-active")
		require.NoError(t, err)

		_, err = store.UpdateWith(ctx, "tenant-active", func(tenant *models.Tenant) error {
			tenant.Name = "Active renamed"
			tenant.Description = "Updated by the test"
			return nil
		})
		require.NoError(t, err)

		_, updated, err := store.SelectByID(ctx, "tenant-active")
		require.NoError(t, err)
		assert.Equal(t, "Active renamed", updated.Name)
		assert.Equal(t, "Updated by the test", updated.Description)
		assert.Equal(t, previous.CreatedAt.UTC(), updated.CreatedAt.UTC())
		assert.True(t, updated.UpdatedAt.After(previous.UpdatedAt))
	})

	t.Run("rejects updating an unknown tenant", func(t *testing.T) {
		_, err := store.UpdateWith(ctx, "tenant-unknown", func(*models.Tenant) error { return nil })
		assert.ErrorIs(t, err, errs.ErrTenantNotFound)
	})

	t.Run("rolls back an update that fails", func(t *testing.T) {
		_, previous, err := store.SelectByID(ctx, "tenant-suspended")
		require.NoError(t, err)

		_, err = store.UpdateWith(ctx, "tenant-suspended", func(tenant *models.Tenant) error {
			tenant.Status = models.TenantActive
			return errs.ErrInvalidTenantStatusTransition
		})
		assert.ErrorIs(t, err, errs.ErrInvalidTenantStatusTransition, "the change is rejected")

		_, err = store.UpdateWith(ctx, "tenant-suspended", func(tenant *models.Tenant) error {
			tenant.Status = models.TenantActive
			tenant.Name = "New"
			return nil
		})
		assert.ErrorIs(t, err, errs.ErrTenantAlreadyExists, "the name is used in the organization")

		_, stored, err := store.SelectByID(ctx, "tenant-suspended")
		require.NoError(t, err)
		assert.Equal(t, previous, stored)

		_, err = store.UpdateWith(ctx, "tenant-suspended", func(tenant *models.Tenant) error {
			tenant.Status = models.TenantActive
			return nil
		})
		assert.NoError(t, err, "a failed update must not keep the row locked")
	})

	t.Run("stores nothing when an insert fails", func(t *testing.T) {
		_, err := store.Insert(ctx, newTenant("tenant-rejected", "org-b", "New"))
		assert.ErrorIs(t, err, errs.ErrTenantAlreadyExists)

		exists, _, err := store.SelectByID(ctx, "tenant-rejected")
		require.NoError(t, err)
		assert.False(t, exists)
	})
}
