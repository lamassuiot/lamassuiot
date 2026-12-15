package postgres

import (
	"context"
	"errors"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	controlPlaneTenantsDBName = "tenants"
	tenantsOrganizationFK     = "tenants_organization_fk"
	tenantsInstanceFK         = "tenants_instance_fk"
)

type ControlPlaneTenantStore struct {
	db      *gorm.DB
	querier *DBQuerier[models.Tenant]
}

func NewControlPlaneTenantRepository(logger *logrus.Entry, db *gorm.DB) (storage.ControlPlaneTenantRepo, error) {
	querier, err := TableQuery(logger, db, controlPlaneTenantsDBName, "id", models.Tenant{})
	if err != nil {
		return nil, err
	}

	return &ControlPlaneTenantStore{
		db:      db,
		querier: querier,
	}, nil
}

func (store *ControlPlaneTenantStore) ListActiveTenants(ctx context.Context) ([]models.Tenant, error) {
	var tenants []models.Tenant
	result := store.db.WithContext(ctx).
		Where("status = ? AND deleted_at IS NULL", models.TenantActive).
		Find(&tenants)
	return tenants, result.Error
}

func (store *ControlPlaneTenantStore) GetActiveTenant(ctx context.Context, tenantID string) (*models.Tenant, error) {
	var tenant models.Tenant
	result := store.db.WithContext(ctx).
		Where("id = ? AND status = ? AND deleted_at IS NULL", tenantID, models.TenantActive).
		First(&tenant)
	if errors.Is(result.Error, gorm.ErrRecordNotFound) {
		return nil, errs.ErrTenantNotFound
	}
	if result.Error != nil {
		return nil, result.Error
	}
	return &tenant, nil
}

func (store *ControlPlaneTenantStore) SelectAll(ctx context.Context, req storage.StorageListRequest[models.Tenant]) (string, error) {
	return store.querier.SelectAll(ctx, req.QueryParams, []GormExtraOps{}, req.ExhaustiveRun, req.ApplyFunc)
}

func (store *ControlPlaneTenantStore) SelectByID(ctx context.Context, id string) (bool, *models.Tenant, error) {
	return store.querier.SelectExists(ctx, id, nil)
}

func (store *ControlPlaneTenantStore) Insert(ctx context.Context, tenant *models.Tenant) (*models.Tenant, error) {
	inserted, err := store.querier.Insert(ctx, tenant, tenant.ID)
	if isForeignKeyViolation(err, tenantsOrganizationFK) {
		return nil, errs.ErrOrganizationNotFound
	}
	if isForeignKeyViolation(err, tenantsInstanceFK) {
		return nil, errs.ErrInstanceNotFound
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return nil, errs.ErrTenantAlreadyExists
	}
	if err != nil {
		return nil, err
	}
	return inserted, nil
}

func (store *ControlPlaneTenantStore) Update(ctx context.Context, tenant *models.Tenant) (*models.Tenant, error) {
	updated, err := store.querier.Update(ctx, tenant, tenant.ID)
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return nil, errs.ErrTenantAlreadyExists
	}
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (store *ControlPlaneTenantStore) UpdateWith(ctx context.Context, id string, fn func(tenant *models.Tenant) error) (*models.Tenant, error) {
	var tenant models.Tenant
	err := store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", id).First(&tenant)
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return errs.ErrTenantNotFound
		}
		if result.Error != nil {
			return result.Error
		}

		if err := fn(&tenant); err != nil {
			return err
		}

		return tx.Where("id = ?", id).Select("*").Updates(&tenant).Error
	})
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return nil, errs.ErrTenantAlreadyExists
	}
	if err != nil {
		return nil, err
	}
	return &tenant, nil
}
