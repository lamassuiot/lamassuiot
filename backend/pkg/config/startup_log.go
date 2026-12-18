package config

import (
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/sirupsen/logrus"
)

type StartupEngineSummary struct {
	Enabled  bool   `yaml:"enabled"`
	Provider string `yaml:"provider"`
}

func SummarizeStorage(cfg cconfig.PluggableStorageEngine) StartupEngineSummary {
	return StartupEngineSummary{Enabled: true, Provider: string(cfg.Provider)}
}

func SummarizeEventBus(cfg cconfig.EventBusEngine) StartupEngineSummary {
	return StartupEngineSummary{Enabled: cfg.Enabled, Provider: string(cfg.Provider)}
}

// LogStartupSummary logs typed service settings and compact engine sections as YAML.
// Settings must be a struct with no raw provider maps or keys shared with engines.
func LogStartupSummary[T any](logger *logrus.Entry, settings T, engines map[string]StartupEngineSummary) {
	summary := struct {
		Settings T                               `yaml:",inline"`
		Engines  map[string]StartupEngineSummary `yaml:",inline"`
	}{Settings: settings, Engines: engines}
	helpers.DebugTypedConfig(logger, "startup configuration loaded", summary)
}
