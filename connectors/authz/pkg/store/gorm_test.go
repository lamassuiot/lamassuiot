package store

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/testutil"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func newTestDB(t *testing.T) *gorm.DB {
	container, err := testutil.RunPostgresEmpty()
	require.NoError(t, err)
	t.Cleanup(func() { container.Cleanup() })
	return container.DB
}

func newTestStore(t *testing.T) *GormPrincipalStore {
	db := newTestDB(t)

	sqlDB, err := db.DB()
	require.NoError(t, err)

	log := logrus.NewEntry(logrus.New())
	log.Logger.SetLevel(logrus.ErrorLevel)
	require.NoError(t, RunMigrations(sqlDB, "", log))

	s, err := NewGormPrincipalStore(db)
	require.NoError(t, err)
	return s
}

func TestGormPrincipalStore_UpdatePersistsZeroValues(t *testing.T) {
	s := newTestStore(t)

	ctx := context.Background()
	principal := &models.Principal{
		ID:          "user-1",
		Name:        "John Doe",
		Description: "Before update",
		Type:        "oidc",
		AuthConfig:  models.AuthConfig{"claims": []any{}},
		Active:      true,
	}

	require.NoError(t, s.Create(ctx, principal))

	principal.Description = ""
	principal.Active = false
	require.NoError(t, s.Update(ctx, principal))

	retrieved, err := s.Get(ctx, "user-1")
	require.NoError(t, err)
	assert.Empty(t, retrieved.Description)
	assert.False(t, retrieved.Active)
}

func TestGormPrincipalStore_ListForTenant(t *testing.T) {
	s := newTestStore(t)

	ctx := context.Background()
	require.NoError(t, s.Create(ctx, &models.Principal{
		ID:         "user-1",
		Name:       "John Doe",
		Type:       "oidc",
		AuthConfig: models.AuthConfig{"claims": []any{}},
		Active:     true,
	}))
	require.NoError(t, s.Associate(ctx, "tenant-1", "user-1", "admin"))

	associations, _, err := s.ListForTenant(ctx, "tenant-1", &resources.QueryParameters{PageSize: 10})
	require.NoError(t, err)
	require.Len(t, associations, 1)
	assert.Equal(t, "user-1", associations[0].PrincipalID)
}

func TestGormPrincipalStore_IsAssociated(t *testing.T) {
	s := newTestStore(t)

	ctx := context.Background()
	require.NoError(t, s.Create(ctx, &models.Principal{
		ID:         "user-1",
		Name:       "John Doe",
		Type:       "oidc",
		AuthConfig: models.AuthConfig{"claims": []any{}},
		Active:     true,
	}))
	require.NoError(t, s.Associate(ctx, "tenant-1", "user-1", "admin"))

	associated, err := s.IsAssociated(ctx, "tenant-1", "user-1")
	require.NoError(t, err)
	assert.True(t, associated)

	associated, err = s.IsAssociated(ctx, "tenant-2", "user-1")
	require.NoError(t, err)
	assert.False(t, associated)
}

func TestGormPrincipalStore_ListTenantIDsForPrincipals(t *testing.T) {
	s := newTestStore(t)

	ctx := context.Background()
	for _, id := range []string{"user-1", "user-2", "user-3"} {
		require.NoError(t, s.Create(ctx, &models.Principal{
			ID:         id,
			Name:       "John Doe",
			Type:       "oidc",
			AuthConfig: models.AuthConfig{"claims": []any{}},
			Active:     true,
		}))
	}
	require.NoError(t, s.Associate(ctx, "tenant-1", "user-1", "admin"))
	require.NoError(t, s.Associate(ctx, "tenant-1", "user-2", "admin"))
	require.NoError(t, s.Associate(ctx, "tenant-2", "user-2", "admin"))
	require.NoError(t, s.Associate(ctx, "tenant-3", "user-3", "admin"))

	tenantIDs, err := s.ListTenantIDsForPrincipals(ctx, []string{"user-1", "user-2"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"tenant-1", "tenant-2"}, tenantIDs)

	tenantIDs, err = s.ListTenantIDsForPrincipals(ctx, []string{"user-missing"})
	require.NoError(t, err)
	assert.Empty(t, tenantIDs)
}
