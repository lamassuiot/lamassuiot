package storage

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

type ControlPlaneTenantRepo interface {
	ListActiveTenants(ctx context.Context) ([]models.Tenant, error)
	GetActiveTenant(ctx context.Context, tenantID string) (*models.Tenant, error)

	SelectAll(ctx context.Context, req StorageListRequest[models.Tenant]) (string, error)
	SelectByID(ctx context.Context, id string) (bool, *models.Tenant, error)
	Insert(ctx context.Context, tenant *models.Tenant) (*models.Tenant, error)
	Update(ctx context.Context, tenant *models.Tenant) (*models.Tenant, error)

	Organizations() ControlPlaneOrganizationRepo
}

type ControlPlaneOrganizationRepo interface {
	SelectAll(ctx context.Context, req StorageListRequest[models.Organization]) (string, error)
	SelectByID(ctx context.Context, id string) (bool, *models.Organization, error)
}
