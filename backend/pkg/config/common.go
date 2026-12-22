package config

import cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"

type CommonServiceConfig struct {
	OtelConfig  cconfig.OTELConfig    `mapstructure:"otel" yaml:"otel"`
	OpenAPI     cconfig.OpenAPIConfig `mapstructure:"openapi" yaml:"openapi"`
	Logs        cconfig.Logging       `mapstructure:"logs" yaml:"logs"`
	Server      cconfig.HttpServer    `mapstructure:"server" yaml:"server"`
	AuthzClient AuthzClient           `mapstructure:"authz_client" yaml:"authz_client"`
}
