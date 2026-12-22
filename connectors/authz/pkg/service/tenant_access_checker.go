package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/store"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

type TenantAccessChecker struct {
	catalog    *store.TenantCatalog
	principals *store.GormPrincipalStore
}

func NewTenantAccessChecker(catalog *store.TenantCatalog, principals *store.GormPrincipalStore) *TenantAccessChecker {
	return &TenantAccessChecker{catalog: catalog, principals: principals}
}

func (c *TenantAccessChecker) IsPrincipalInTenant(ctx context.Context, tenantID, principalID string) (bool, error) {
	status, err := c.catalog.GetTenantStatus(ctx, tenantID)
	if errors.Is(err, errs.ErrTenantNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrTenantCheckUnavailable, err)
	}
	if status != coremodels.TenantActive {
		return false, nil
	}

	associated, err := c.principals.IsAssociated(ctx, tenantID, principalID)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrTenantCheckUnavailable, err)
	}
	return associated, nil
}
