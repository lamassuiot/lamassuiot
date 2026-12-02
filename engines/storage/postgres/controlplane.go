package postgres

import (
	"context"
	"errors"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

const (
	controlPlaneTenantsDBName       = "tenants"
	controlPlaneOrganizationsDBName = "organizations"
	tenantsOrganizationFK           = "tenants_organization_fk"
	tenantsInstanceFK               = "tenants_instance_fk"
)

type ControlPlaneTenantStore struct {
	db            *gorm.DB
	querier       *DBQuerier[models.Tenant]
	organizations storage.ControlPlaneOrganizationRepo
}

func NewControlPlaneTenantRepository(logger *logrus.Entry, db *gorm.DB) (storage.ControlPlaneTenantRepo, error) {
	querier, err := TableQuery(logger, db, controlPlaneTenantsDBName, "id", models.Tenant{})
	if err != nil {
		return nil, err
	}

	organizations, err := NewControlPlaneOrganizationRepository(logger, db)
	if err != nil {
		return nil, err
	}

	return &ControlPlaneTenantStore{
		db:            db,
		querier:       querier,
		organizations: organizations,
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

func (store *ControlPlaneTenantStore) Organizations() storage.ControlPlaneOrganizationRepo {
	return store.organizations
}

type ControlPlaneOrganizationStore struct {
	querier *DBQuerier[models.Organization]
}

func NewControlPlaneOrganizationRepository(logger *logrus.Entry, db *gorm.DB) (storage.ControlPlaneOrganizationRepo, error) {
	querier, err := TableQuery(logger, db, controlPlaneOrganizationsDBName, "id", models.Organization{})
	if err != nil {
		return nil, err
	}

	return &ControlPlaneOrganizationStore{querier: querier}, nil
}

func (store *ControlPlaneOrganizationStore) SelectAll(ctx context.Context, req storage.StorageListRequest[models.Organization]) (string, error) {
	return store.querier.SelectAll(ctx, req.QueryParams, []GormExtraOps{}, req.ExhaustiveRun, req.ApplyFunc)
}

func (store *ControlPlaneOrganizationStore) SelectByID(ctx context.Context, id string) (bool, *models.Organization, error) {
	return store.querier.SelectExists(ctx, id, nil)
}
