package service

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/store"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func newTestAccessChecker(t *testing.T) (*TenantAccessChecker, *gorm.DB) {
	t.Helper()

	db := setupDBWithAuthzMigrations(t, "../../examples/iot/migrations.sql")
	require.NoError(t, testutil.CreateControlPlaneTenants(db, map[string]string{
		"tenant-active":    "ACTIVE",
		"tenant-suspended": "SUSPENDED",
		"tenant-deleted":   "DELETED",
		"tenant-restoring": "RESTORING",
	}))

	principals, err := store.NewGormPrincipalStore(db)
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, principals.Create(ctx, &models.Principal{
		ID:         "user-1",
		Name:       "John Doe",
		Type:       "oidc",
		AuthConfig: models.AuthConfig{"claims": []any{}},
		Active:     true,
	}))
	for _, tenantID := range []string{"tenant-active", "tenant-suspended", "tenant-deleted", "tenant-restoring"} {
		require.NoError(t, principals.Associate(ctx, tenantID, "user-1", "admin"))
	}

	return NewTenantAccessChecker(store.NewTenantCatalog(db), principals), db
}

func TestTenantAccessChecker_IsPrincipalInTenant(t *testing.T) {
	checker, _ := newTestAccessChecker(t)
	ctx := context.Background()

	cases := map[string]struct {
		tenantID    string
		principalID string
		want        bool
	}{
		"active and associated":     {"tenant-active", "user-1", true},
		"active but not associated": {"tenant-active", "user-2", false},
		"suspended":                 {"tenant-suspended", "user-1", false},
		"deleted":                   {"tenant-deleted", "user-1", false},
		"restoring":                 {"tenant-restoring", "user-1", false},
		"missing tenant":            {"tenant-missing", "user-1", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			belongs, err := checker.IsPrincipalInTenant(ctx, tc.tenantID, tc.principalID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, belongs)
		})
	}
}

func TestTenantAccessChecker_DatabaseFailure(t *testing.T) {
	checker, db := newTestAccessChecker(t)

	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	_, err = checker.IsPrincipalInTenant(context.Background(), "tenant-active", "user-1")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrTenantCheckUnavailable)
}
