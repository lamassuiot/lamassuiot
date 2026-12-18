package config

import (
	"strings"
	"testing"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

func TestLogStartupSummarySupportsServiceSpecificEngineSections(t *testing.T) {
	logger, hook := logtest.NewNullLogger()
	logger.SetLevel(logrus.DebugLevel)
	settings := struct {
		Label    string
		Password cconfig.Password
	}{Label: "example-service", Password: "fixture-service-secret"}

	LogStartupSummary(logrus.NewEntry(logger), settings, map[string]StartupEngineSummary{
		"subscriber_event_bus": SummarizeEventBus(cconfig.EventBusEngine{
			Enabled: true, Provider: cconfig.Amqp, Config: map[string]any{"future_secret": "fixture-engine-secret"},
		}),
		"storage": SummarizeStorage(cconfig.PluggableStorageEngine{Provider: cconfig.Postgres}),
	})

	entry := hook.LastEntry()
	require.NotNil(t, entry)
	_, data, ok := strings.Cut(entry.Message, "\n")
	require.True(t, ok)
	require.NotContains(t, data, "fixture-service-secret")
	require.NotContains(t, data, "fixture-engine-secret")
	var summary map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(data), &summary))
	require.Equal(t, map[string]any{
		"label":    "example-service",
		"password": cconfig.PasswordMask,
		"storage":  map[any]any{"enabled": true, "provider": "postgres"},
		"subscriber_event_bus": map[any]any{
			"enabled": true, "provider": "amqp",
		},
	}, summary)
}
