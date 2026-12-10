package config

import cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"

type TenantManagerConfig struct {
	OtelConfig  cconfig.OTELConfig             `mapstructure:"otel"`
	OpenAPI     cconfig.OpenAPIConfig          `mapstructure:"openapi"`
	Logs        cconfig.Logging                `mapstructure:"logs"`
	Server      cconfig.HttpServer             `mapstructure:"server"`
	Storage     cconfig.PluggableStorageEngine `mapstructure:"storage"`
	AuthzClient AuthzClient                    `mapstructure:"authz_client"`
}
