package config

import (
	"time"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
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
//
// RestrictedAlgorithms is the system crypto policy, a deny-list of key families and sizes that no new key or new
// certificate may use. Absent or null means the factory default (the v4 baseline: RSA below 3072, ECDSA below 384,
// AES below 256); an explicit empty list means no restriction.
type CryptoPolicy struct {
	AESModes             models.AESModes         `mapstructure:"aes_modes"`
	RestrictedAlgorithms *[]models.AlgorithmRule `mapstructure:"restricted_algorithms"`
	Recompute            CryptoMarksRecompute    `mapstructure:"recompute"`
}

// EffectiveRestrictedAlgorithms resolves the factory default when the operator did not set the list.
func (p CryptoPolicy) EffectiveRestrictedAlgorithms() []models.AlgorithmRule {
	if p.RestrictedAlgorithms == nil {
		return keypolicy.DefaultRestricted()
	}
	return *p.RestrictedAlgorithms
}

// CryptoMarksRecompute paces the startup routine that recomputes the crypto marks of existing objects.
type CryptoMarksRecompute struct {
	BatchSize int           `mapstructure:"batch_size"`
	Pause     time.Duration `mapstructure:"pause"`
}

// WithDefaults fills a batch of 500 objects and a pause of 250ms between batches.
func (r CryptoMarksRecompute) WithDefaults() CryptoMarksRecompute {
	if r.BatchSize <= 0 {
		r.BatchSize = 500
	}
	if r.Pause <= 0 {
		r.Pause = 250 * time.Millisecond
	}
	return r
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
