package api

import (
	"context"
	"io"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authzconfig "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/store"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/testutil"
)

func TestBootstrapPrincipalStoresDescriptionOnCreateOnly(t *testing.T) {
	ctx := context.Background()

	container, err := testutil.RunPostgresWithMigration("../../examples/iot/migrations.sql")
	require.NoError(t, err)
	t.Cleanup(func() { container.Cleanup() })

	sqlDB, err := container.DB.DB()
	require.NoError(t, err)
	log := logrus.NewEntry(logrus.New())
	log.Logger.SetOutput(io.Discard)
	require.NoError(t, store.RunMigrations(sqlDB, "", log))

	pm, err := service.NewPrincipalManager(container.DB, "", true)
	require.NoError(t, err)

	entry := authzconfig.BootstrapEntry{
		PrincipalID:   "x509:lamassu-authz",
		PrincipalName: "AuthZ Workload (k8s resource)",
		Description:   "k8s:workload:authz",
		PrincipalType: "x509",
	}
	require.NoError(t, bootstrapPrincipal(ctx, pm, entry, log))

	p, err := pm.GetPrincipal(ctx, entry.PrincipalID)
	require.NoError(t, err)
	assert.Equal(t, "AuthZ Workload (k8s resource)", p.Name)
	assert.Equal(t, "k8s:workload:authz", p.Description)

	// Bootstrap is create-if-not-exists: a changed entry must not rewrite the principal.
	entry.Description = "changed"
	require.NoError(t, bootstrapPrincipal(ctx, pm, entry, log))
	p, err = pm.GetPrincipal(ctx, entry.PrincipalID)
	require.NoError(t, err)
	assert.Equal(t, "k8s:workload:authz", p.Description)
}
