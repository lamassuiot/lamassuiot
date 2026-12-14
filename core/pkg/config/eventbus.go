package config

type EventBusEngine struct {
	LogLevel LogLevel         `mapstructure:"log_level"`
	Enabled  bool             `mapstructure:"enabled"`
	Provider EventBusProvider `mapstructure:"provider"`
	Config   map[string]any   `mapstructure:",remain"`
}

func (c EventBusEngine) MarshalYAML() (any, error) {
	return struct {
		LogLevel LogLevel         `yaml:"log_level,omitempty"`
		Enabled  bool             `yaml:"enabled,omitempty"`
		Provider EventBusProvider `yaml:"provider,omitempty"`
		Config   map[string]any   `yaml:",inline"`
	}{
		LogLevel: c.LogLevel,
		Enabled:  c.Enabled,
		Provider: c.Provider,
		Config:   redactConfigMap(c.Config),
	}, nil
}

type EventBusProvider string

const (
	Amqp      EventBusProvider = "amqp"
	AWSSqsSns EventBusProvider = "aws_sqs_sns"
)
