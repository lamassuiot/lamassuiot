package services

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

type TenantManagerService interface {
	GetTenants(ctx context.Context, input GetTenantsInput) (string, error)
	GetTenantByID(ctx context.Context, input GetTenantByIDInput) (*models.Tenant, error)
	CreateTenant(ctx context.Context, input CreateTenantInput) (*models.Tenant, error)
	UpdateTenant(ctx context.Context, input UpdateTenantInput) (*models.Tenant, error)
	UpdateTenantStatus(ctx context.Context, input UpdateTenantStatusInput) (*models.Tenant, error)
}

type GetTenantsInput struct {
	resources.ListInput[models.Tenant]
}

type GetTenantByIDInput struct {
	ID string `validate:"required"`
}

type CreateTenantInput struct {
	Name        string `validate:"required,max=80"`
	Description string `validate:"max=240"`
}

type UpdateTenantInput struct {
	ID          string `validate:"required"`
	Name        string `validate:"required,max=80"`
	Description string `validate:"max=240"`
}

type UpdateTenantStatusInput struct {
	ID        string              `validate:"required"`
	NewStatus models.TenantStatus `validate:"required"`
}
