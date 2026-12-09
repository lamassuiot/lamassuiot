package config

import (
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
)

type KMSConfig struct {
	OtelConfig         cconfig.OTELConfig             `mapstructure:"otel"`
	OpenAPI            cconfig.OpenAPIConfig          `mapstructure:"openapi"`
	Logs               cconfig.Logging                `mapstructure:"logs"`
	Server             cconfig.HttpServer             `mapstructure:"server"`
	PublisherEventBus  cconfig.EventBusEngine         `mapstructure:"publisher_event_bus"`
	Storage            cconfig.PluggableStorageEngine `mapstructure:"storage"`
	AuthzClient        AuthzClient                    `mapstructure:"authz_client"`
	CryptoEngineConfig CryptoEngines                  `mapstructure:"crypto_engines"`
	CryptoPolicy       CryptoPolicy                   `mapstructure:"crypto_policy"`
}

// CryptoPolicy turns on the AES compatibility modes (C4 D3). Both are off by default: AES-GCM is the only mode a default
// deployment offers. ECB leaks patterns of the plaintext and CBC has no integrity; turn them on only for clients that
// cannot use GCM.
type CryptoPolicy struct {
	AllowECB bool `mapstructure:"allow_ecb"`
	AllowCBC bool `mapstructure:"allow_cbc"`
}

type CryptoEngines struct {
	LogLevel      cconfig.LogLevel `mapstructure:"log_level"`
	DefaultEngine string           `mapstructure:"default_id"`
	// MigrateKeysFormat is deprecated and ignored: it renamed on startup the keys whose key_id was not the digest of
	// their public key. Since the KMIP managed objects (C2) a key keeps the reference its engine gives it, and the KMS
	// only logs a warning when the option is set. It stays so that existing configurations still load.
	MigrateKeysFormat bool                         `mapstructure:"migrate_keys_format"`
	CryptoEngines     []cconfig.CryptoEngineConfig `mapstructure:"engines"`
}
