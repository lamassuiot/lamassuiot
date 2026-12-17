package store

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/testutil"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantCatalog_GetTenantStatus(t *testing.T) {
	db := newTestDB(t)
	require.NoError(t, testutil.CreateControlPlaneTenants(db, map[string]string{
		"tenant-active":  "ACTIVE",
		"tenant-deleted": "DELETED",
	}))

	catalog := NewTenantCatalog(db)
	ctx := context.Background()

	status, err := catalog.GetTenantStatus(ctx, "tenant-active")
	require.NoError(t, err)
	assert.Equal(t, coremodels.TenantActive, status)

	status, err = catalog.GetTenantStatus(ctx, "tenant-deleted")
	require.NoError(t, err)
	assert.Equal(t, coremodels.TenantDeleted, status)

	_, err = catalog.GetTenantStatus(ctx, "tenant-missing")
	assert.ErrorIs(t, err, errs.ErrTenantNotFound)
}
