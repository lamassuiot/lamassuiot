package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"gorm.io/gorm"
)

type TenantCatalog struct {
	db *gorm.DB
}

func NewTenantCatalog(db *gorm.DB) *TenantCatalog {
	return &TenantCatalog{db: db}
}

func (c *TenantCatalog) GetTenantStatus(ctx context.Context, tenantID string) (coremodels.TenantStatus, error) {
	var tenant coremodels.Tenant
	err := c.db.WithContext(ctx).Table("controlplane.tenants").Select("status").Where("id = ?", tenantID).Take(&tenant).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", errs.ErrTenantNotFound
	}
	if err != nil {
		return "", fmt.Errorf("get tenant status: %w", err)
	}
	return tenant.Status, nil
}

func (c *TenantCatalog) ListActiveTenants(ctx context.Context, tenantIDs []string) ([]coremodels.Tenant, error) {
	var tenants []coremodels.Tenant
	err := c.db.WithContext(ctx).Table("controlplane.tenants").Select("id", "name").
		Where("id IN ? AND status = ?", tenantIDs, coremodels.TenantActive).Order("name").Find(&tenants).Error
	if err != nil {
		return nil, fmt.Errorf("list active tenants: %w", err)
	}
	return tenants, nil
}
