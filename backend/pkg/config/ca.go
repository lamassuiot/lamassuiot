package config

import (
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
)

type CAServiceConfig struct {
	CommonServiceConfig      `mapstructure:",squash" yaml:",inline"`
	KMSClient                KMSClient             `mapstructure:"kms_client" yaml:"kms_client"`
	CertificateMonitoringJob cconfig.MonitoringJob `mapstructure:"certificate_monitoring_job" yaml:"certificate_monitoring_job"`
	AllowCascadeDelete       bool                  `mapstructure:"allow_cascade_delete" yaml:"allow_cascade_delete"`
}

type CAConfig struct {
	CAServiceConfig   `mapstructure:",squash" yaml:",inline"`
	PublisherEventBus cconfig.EventBusEngine         `mapstructure:"publisher_event_bus"`
	Storage           cconfig.PluggableStorageEngine `mapstructure:"storage"`
	VAServerDomains   []string                       `mapstructure:"va_server_domains"`
}
