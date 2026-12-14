package config

type PluggableStorageEngine struct {
	LogLevel LogLevel `mapstructure:"log_level"`

	Provider StorageProvider `mapstructure:"provider"`
	Config   map[string]any  `mapstructure:"config,remain"`
}

func (c PluggableStorageEngine) MarshalYAML() (any, error) {
	return struct {
		LogLevel LogLevel        `yaml:"log_level,omitempty"`
		Provider StorageProvider `yaml:"provider,omitempty"`
		Config   map[string]any  `yaml:",inline"`
	}{
		LogLevel: c.LogLevel,
		Provider: c.Provider,
		Config:   redactConfigMap(c.Config),
	}, nil
}

type StorageProvider string

const (
	Postgres StorageProvider = "postgres"
	CouchDB  StorageProvider = "couch_db"
	DynamoDB StorageProvider = "dynamo_db"
)
