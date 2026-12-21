package helpers_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	backend "github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/redaction"
	vault "github.com/lamassuiot/lamassuiot/v4/engines/crypto/vaultkv2/config"
	amqp "github.com/lamassuiot/lamassuiot/v4/engines/eventbus/amqp/config"
	pg "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/config"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/bridges/otellogrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/noop"
)

func TestSensitiveStructuredLog(t *testing.T) {
	type credentials struct {
		Name     string
		Token    string         `sensitive:"true"`
		Values   map[string]any `sensitive:"true"`
		Password config.Password
		Key      string `sensitive:"true"`
	}
	c := credentials{
		Name: "visible-name", Token: "hidden-token", Values: map[string]any{"custom": "hidden-map"},
		Password: "hidden-pass", Key: "hidden-key",
	}
	data := map[string]any{"items": []any{&c}}
	for _, level := range []config.LogLevel{config.Debug, config.Trace} {
		logger := helpers.SetupLogger(level, "test", "redaction")
		for _, formatter := range []logrus.Formatter{helpers.LogFormatter, &logrus.JSONFormatter{}} {
			var out bytes.Buffer
			logger.Logger.SetOutput(&out)
			logger.Logger.SetFormatter(formatter)
			entry := logger.WithField("data", data)
			entry.Debug("test")
			entry.Trace("test")
			require.Same(t, &c, entry.Data["data"].(map[string]any)["items"].([]any)[0])
			require.NotContains(t, out.String(), "hidden-")
			require.Contains(t, out.String(), "visible-name")
			require.Contains(t, out.String(), redaction.Mask)
		}
	}
	require.Equal(t, "hidden-map", c.Values["custom"])
	require.Equal(t, "hidden-token", c.Token)
	require.Same(t, &c, data["items"].([]any)[0])
}

func TestSensitiveLoadedConfig(t *testing.T) {
	f := filepath.Join(t.TempDir(), "kms.yml")
	require.NoError(t, os.WriteFile(f, []byte(`storage:
  provider: postgres
  password: hidden-postgres
publisher_event_bus:
  provider: amqp
  basic_auth:
    password: hidden-amqp
crypto_engines:
  engines:
    - id: visible-vault
      type: hashicorp_vault
      secret_id: hidden-vault
      auto_unseal_keys: [hidden-unseal]
    - id: other
      type: custom
      extension: hidden-future-provider
`), 0600))
	t.Setenv("LAMASSU_CONFIG_FILE", f)
	t.Setenv("LAMASSU_POSTGRES_PASSWORD", "hidden-env")
	t.Setenv("LAMASSU_AMQP_PASSWORD", "hidden-amqp")
	cfg, err := config.LoadConfig[backend.KMSConfig](nil)
	require.NoError(t, err)
	assertStartupLog(t, cfg, "visible-vault")
	storage, err := config.DecodeStruct[pg.PostgresPSEConfig](cfg.Storage.Config)
	require.NoError(t, err)
	require.Equal(t, config.Password("hidden-env"), storage.Password)
	bus, err := config.DecodeStruct[amqp.AMQPConnection](cfg.PublisherEventBus.Config)
	require.NoError(t, err)
	require.Equal(t, config.Password("hidden-amqp"), bus.BasicAuth.Password)
	engine, err := config.CryptoEngineConfigAdapter[vault.HashicorpVaultSDK]{}.Marshal(cfg.CryptoEngineConfig.CryptoEngines[0])
	require.NoError(t, err)
	require.Equal(t, config.Password("hidden-vault"), engine.Config.SecretID)
	require.Equal(t, config.Password("hidden-unseal"), engine.Config.AutoUnsealKeys[0])
	require.Equal(t, "hidden-future-provider", cfg.CryptoEngineConfig.CryptoEngines[1].Config["extension"])
}

func TestSensitiveStartupConfig(t *testing.T) {
	cfg := config.HTTPClient{
		AuthMTLSOptions:   config.AuthMTLSOptions{KeyFile: "hidden-legacy-pem", KeyContent: "hidden-key-content"},
		AuthJWTOptions:    config.AuthJWTOptions{ClientID: "visible-client", ClientSecret: "hidden-oidc"},
		AuthApiKeyOptions: config.AuthApiKeyOptions{Key: "hidden-key"},
	}
	assertStartupLog(t, &cfg, "visible-client")
	assertStartupLog(t, backend.SMTPServer{Host: "visible-host", Password: "hidden-smtp"}, "visible-host")
}

func assertStartupLog(t *testing.T, cfg any, visible string) {
	t.Helper()
	for _, level := range []logrus.Level{logrus.DebugLevel, logrus.TraceLevel} {
		t.Run(level.String(), func(t *testing.T) {
			var out bytes.Buffer
			logger := logrus.New()
			logger.SetLevel(level)
			logger.SetOutput(&out)
			helpers.LogConfig(logger, cfg)
			require.NotContains(t, out.String(), "hidden-")
			require.Contains(t, out.String(), visible)
			require.Contains(t, out.String(), redaction.Mask)
		})
	}
}

func TestSensitiveOpaqueFields(t *testing.T) {
	type state struct {
		internal config.Password
	}
	for _, v := range []any{
		state{config.Password("hidden-private")},
		models.Channel{Type: models.ChannelTypeWebhook, Config: map[string]any{"webhook_url": "hidden-url", "key": "hidden-value"}},
	} {
		var out bytes.Buffer
		logger := helpers.SetupLogger(config.Info, "test", "redaction")
		logger.Logger.SetOutput(&out)
		logger.WithField("data", v).Info("test")
		require.NotContains(t, out.String(), "hidden-")
	}
}

func TestSensitiveRedactionKeepsErrorMessages(t *testing.T) {
	cause := errors.New("visible-cause")
	for _, err := range []error{fmt.Errorf("visible-context: %w", cause), errors.Join(cause, errors.New("visible-second"))} {
		for _, formatter := range []logrus.Formatter{helpers.LogFormatter, &logrus.JSONFormatter{}} {
			var out bytes.Buffer
			logger := helpers.SetupLogger(config.Info, "test", "redaction")
			logger.Logger.SetOutput(&out)
			logger.Logger.SetFormatter(formatter)
			logger.WithError(err).Error("failed")
			require.Contains(t, out.String(), "visible-cause")
			require.NotContains(t, out.String(), redaction.Mask)
		}
	}
}

type recordingProvider struct {
	noop.LoggerProvider
	recorder *recordingLogger
}

func (p recordingProvider) Logger(string, ...log.LoggerOption) log.Logger { return p.recorder }

type recordingLogger struct {
	noop.Logger
	attributes bytes.Buffer
}

func (l *recordingLogger) Emit(_ context.Context, r log.Record) {
	r.WalkAttributes(func(a attribute.KeyValue) bool {
		fmt.Fprint(&l.attributes, a)
		return true
	})
}

func TestSensitiveFieldsMaskedBeforeTelemetry(t *testing.T) {
	logger := helpers.SetupLogger(config.Trace, "test", "redaction")
	// Replace only this logger's exporter, preserving the production hook order.
	recorder := &recordingLogger{}
	hooks := logger.Logger.Hooks[logrus.TraceLevel]
	for i, hook := range hooks {
		if _, ok := hook.(*otellogrus.Hook); ok {
			hooks[i] = otellogrus.NewHook("test", otellogrus.WithLoggerProvider(recordingProvider{recorder: recorder}))
		}
	}
	logger.WithField("webhook", models.WebhookCall{Name: "visible-webhook", Url: "hidden-url"}).Trace("calling")
	require.Contains(t, recorder.attributes.String(), "visible-webhook")
	require.Contains(t, recorder.attributes.String(), redaction.Mask)
	require.NotContains(t, recorder.attributes.String(), "hidden-url")
}

type failingConfig struct{}

func (failingConfig) MarshalYAML() (any, error) {
	return nil, errors.New("hidden-marshal-error")
}

func TestSensitiveConfigRenderingFailure(t *testing.T) {
	var out bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&out)
	helpers.LogConfig(logger, failingConfig{})
	require.Empty(t, out.String())
	logger.SetLevel(logrus.DebugLevel)
	helpers.LogConfig(logger, failingConfig{})
	require.Contains(t, out.String(), "could not render configuration")
	require.NotContains(t, out.String(), "hidden-")
}
