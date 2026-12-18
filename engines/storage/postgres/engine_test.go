package postgres

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func TestEngineLogsStorageDetails(t *testing.T) {
	Register()
	logger, hook := logtest.NewNullLogger()
	logger.SetLevel(logrus.DebugLevel)
	_, err := storage.GetEngineBuilder(config.Postgres)(logrus.NewEntry(logger), config.PluggableStorageEngine{
		Provider: config.Postgres,
		Config: map[string]any{
			"hostname":      "db.example",
			"port":          15432,
			"username":      "fixture-user",
			"password":      "fixture-password",
			"future_option": "fixture-secret",
		},
	})
	require.NoError(t, err)
	entry := hook.LastEntry()
	require.NotNil(t, entry)
	for _, diagnostic := range []string{"PostgreSQL storage configured:\n", "hostname: db.example", "port: 15432", "username: fixture-user", "password: '*************'"} {
		require.Contains(t, entry.Message, diagnostic)
	}
	require.NotContains(t, entry.Message, "fixture-password")
	require.NotContains(t, entry.Message, "fixture-secret")
}
