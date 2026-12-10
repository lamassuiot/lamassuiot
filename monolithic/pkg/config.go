package pkg

import (
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	authzconfig "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/config"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	laws "github.com/lamassuiot/lamassuiot/v4/shared/aws"
)

type LamassuMonolithicAssembleMode string

const (
	//all Lamassu service but the proxy server are deployed in memory. If services interact between them,
	//they do so by using each other's Business Logic (aka Service).
	InMemory LamassuMonolithicAssembleMode = "IN_MEMORY"
	//each Lamassu service is deployed as separate HTTP servers. If services interact between them, HTTP clients (SDKs) are used
	Http LamassuMonolithicAssembleMode = "HTTP"
)

type MonolithicConfig struct {
	OtelConfig            cconfig.OTELConfig             `mapstructure:"otel"`
	Logs                  cconfig.Logging                `mapstructure:"logs"`
	PublisherEventBus     cconfig.EventBusEngine         `mapstructure:"publisher_event_bus"`
	SubscriberEventBus    cconfig.EventBusEngine         `mapstructure:"subscriber_event_bus"`
	SubscriberDLQEventBus cconfig.EventBusEngine         `mapstructure:"subscriber_dlq_event_bus"`
	Storage               cconfig.PluggableStorageEngine `mapstructure:"storage"`
	CryptoEngines         []cconfig.CryptoEngineConfig   `mapstructure:"crypto_engines"`
	Monitoring            cconfig.MonitoringJob          `mapstructure:"monitoring"`
	Domains               []string                       `mapstructure:"domains"`
	AssemblyMode          LamassuMonolithicAssembleMode  `mapstructure:"assembly_mode"`
	GatewayPortHttps      int                            `mapstructure:"gateway_port_https"`
	GatewayPortHttp       int                            `mapstructure:"gateway_port_http"`
	AWSIoTManager         MonolithicAWSIoTManagerConfig  `mapstructure:"aws_iot_manager"`
	VAStorageDir          string                         `mapstructure:"va_storage_directory"`
	UIPort                int                            `mapstructure:"ui_port"`
	WfxNorthPort          int                            `mapstructure:"wfx_north_port"`
	WfxSouthPort          int                            `mapstructure:"wfx_south_port"`
	AuthzProxyPrefixes    []string                       `mapstructure:"authz_proxy_prefixes"`
	PopulateSampleData    bool                           `mapstructure:"populate_sample_data"`
	SSEEnabled            bool                           `mapstructure:"sse_enabled"`
	AuthzConfig           *authzconfig.AuthzConfig       `mapstructure:"authz"`
	// CryptoPolicy is the KMS system crypto policy; its zero value is the strict factory default.
	CryptoPolicy config.CryptoPolicy `mapstructure:"crypto_policy"`
}

type MonolithicAWSIoTManagerConfig struct {
	Enabled      bool              `mapstructure:"enabled"`
	ConnectorID  string            `mapstructure:"connector_id"`
	AWSSDKConfig laws.AWSSDKConfig `mapstructure:"aws_config"`
}
