package config

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

type TestServiceConfig struct {
	Logs        Logging    `mapstructure:"logs"`
	SecretValue Password   `mapstructure:"secret_value"`
	HttpServer  HttpServer `mapstructure:"http_server"`
}

func TestReadConfigWithDefaults(t *testing.T) {
	configFilePath := "testdata/test-config.yml"

	var defaults = TestServiceConfig{
		HttpServer: HttpServer{
			Port: 8080,
		},
		SecretValue: Password("mysuperpass"),
	}

	config, err := readConfig[TestServiceConfig](configFilePath, &defaults)
	assert.NoError(t, err)
	assert.NotEqual(t, defaults.HttpServer.Port, config.HttpServer.Port)
	assert.Equal(t, config.HttpServer.Port, 7777)                //Make sure config file has precedence
	assert.Equal(t, config.SecretValue, Password("mysuperpass")) //Make sure default value is used
	assert.Equal(t, config.HttpServer.ListenAddress, "0.0.0.0")
}

func TestReadConfig(t *testing.T) {
	// Test case 1: Valid config file
	configFilePath := "testdata/test-config.yml"

	expectedConfig := TestServiceConfig{
		Logs: Logging{
			Level: "info",
		},
	}

	config, err := readConfig[TestServiceConfig](configFilePath, nil)
	assert.NoError(t, err)
	assert.Equal(t, expectedConfig.Logs.Level, config.Logs.Level)
}

func TestReadConfigMissing(t *testing.T) {
	configFilePath := "testdata/config-missing.yml"
	config, err := readConfig[TestServiceConfig](configFilePath, nil)
	assert.Error(t, err)
	assert.Nil(t, config)
}

func TestReadConfigWrong(t *testing.T) {
	configFilePath := "testdata/wrong-config.yml"
	config, err := readConfig[TestServiceConfig](configFilePath, nil)
	assert.Error(t, err)
	assert.Nil(t, config)
}

func TestReadConfigWrongExtensionTxt(t *testing.T) {
	configFilePath := "testdata/wrong-config.txt"
	config, err := readConfig[TestServiceConfig](configFilePath, nil)
	assert.Error(t, err)
	assert.Nil(t, config)
}

func TestReadConfigUnexpected(t *testing.T) {
	configFilePath := "testdata/unexpected-config.yml"
	config, err := readConfig[TestServiceConfig](configFilePath, nil)
	assert.Error(t, err)
	assert.Nil(t, config)
}

func TestLoadConfigFromEnv(t *testing.T) {
	t.Cleanup(func() {
		os.Unsetenv("LAMASSU_CONFIG_FILE")
	})

	configFilePath := "testdata/test-config.yml"
	os.Setenv("LAMASSU_CONFIG_FILE", configFilePath)

	expectedConfig := TestServiceConfig{
		Logs: Logging{
			Level: "info",
		},
	}

	config, err := LoadConfig[TestServiceConfig](nil)
	assert.NoError(t, err)
	assert.Equal(t, expectedConfig.Logs.Level, config.Logs.Level)
}

func TestLoadConfigFromEnvMissingFile(t *testing.T) {
	t.Cleanup(func() {
		os.Unsetenv("LAMASSU_CONFIG_FILE")
	})

	configFilePath := "testdata/test-config-missing.yml"
	os.Setenv("LAMASSU_CONFIG_FILE", configFilePath)

	config, err := LoadConfig[TestServiceConfig](nil)
	assert.Error(t, err)
	assert.Nil(t, config)
}

func TestLoadConfigFromEnvRejectsEmptyCredentialEnvironmentVariable(t *testing.T) {
	t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, `
storage:
  provider: postgres
  password: yaml-pg-password
`))
	t.Setenv("LAMASSU_POSTGRES_PASSWORD", "")

	config, err := LoadConfig[CredentialOverrideConfig](nil)

	require.ErrorContains(t, err, "LAMASSU_POSTGRES_PASSWORD is set but empty")
	assert.Nil(t, config)
}

func TestLoadConfigFromUnsetEnv(t *testing.T) {
	config, err := LoadConfig[TestServiceConfig](nil)
	assert.Error(t, err)
	assert.Nil(t, config)
}

type CredentialOverrideConfig struct {
	Storage           PluggableStorageEngine `mapstructure:"storage"`
	PublisherEventBus EventBusEngine         `mapstructure:"publisher_event_bus"`
	SMTPServer        struct {
		Username string `mapstructure:"username"`
		Password string `mapstructure:"password"`
		Host     string `mapstructure:"host"`
	} `mapstructure:"smtp_server"`
	AuthzDB     PluggableStorageEngine            `mapstructure:"authz_db"`
	Credentials map[string]PluggableStorageEngine `mapstructure:"credentials"`
}

type testPostgresConfig struct {
	Password Password `mapstructure:"password"`
}

type testAMQPConfig struct {
	BasicAuth struct {
		Password Password `mapstructure:"password"`
	} `mapstructure:"basic_auth"`
}

func TestCredentialSchemaEnvPart(t *testing.T) {
	assert.Equal(t, "PKI", credentialSchemaEnvPart("pki"))
	assert.Equal(t, "PKI_V2", credentialSchemaEnvPart("pki-v2"))
	assert.Equal(t, "PKI_V2", credentialSchemaEnvPart("pki.v2"))
}

func TestReadConfigRejectsCredentialSchemaEnvironmentNameCollisions(t *testing.T) {
	t.Setenv("LAMASSU_AUTHZ_CREDENTIALS_PKI_V2_USERNAME", "env-user")

	_, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
credentials:
  pki.v2:
    provider: postgres
  pki_v2:
    provider: postgres
`), nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "pki.v2")
	assert.Contains(t, err.Error(), "pki_v2")
	assert.Contains(t, err.Error(), "LAMASSU_AUTHZ_CREDENTIALS_PKI_V2")
}

func TestReadConfigAllowsCredentialSchemaEnvironmentNameCollisionsWithoutOverrides(t *testing.T) {
	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
credentials:
  pki.v2:
    provider: postgres
    username: yaml-v2-user
  pki_v2:
    provider: postgres
    username: yaml-underscore-user
`), nil)

	require.NoError(t, err)
	assert.NotNil(t, config)
}

func TestReadConfigPreservesCredentialSchemaNamesContainingDots(t *testing.T) {
	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
credentials:
  pki.v2:
    provider: postgres
`), nil)

	require.NoError(t, err)
	require.Contains(t, config.Credentials, "pki.v2")
	assert.Equal(t, StorageProvider("postgres"), config.Credentials["pki.v2"].Provider)
}

func TestReadConfigIgnoresCredentialEnvironmentVariablesForAbsentSchemas(t *testing.T) {
	t.Setenv("LAMASSU_AUTHZ_CREDENTIALS_FOO_USERNAME", "env-foo-user")

	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
credentials:
  pki:
    provider: postgres
    username: yaml-pki-user
`), nil)
	require.NoError(t, err)

	require.Len(t, config.Credentials, 1)
	assert.Equal(t, "yaml-pki-user", config.Credentials["pki"].Config["username"])
	_, exists := config.Credentials["foo"]
	assert.False(t, exists)
}

func TestReadConfigRejectsEmptyCredentialEnvironmentVariablesForSchema(t *testing.T) {
	t.Setenv("LAMASSU_AUTHZ_CREDENTIALS_PKI_PASSWORD", "")

	_, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
credentials:
  pki:
    provider: postgres
    password: yaml-pki-password
`), nil)

	require.ErrorContains(t, err, "LAMASSU_AUTHZ_CREDENTIALS_PKI_PASSWORD is set but empty")
}

func TestReadConfigAllowsEmptyCredentialEnvironmentVariableWithEmptyYAMLValue(t *testing.T) {
	t.Setenv("LAMASSU_POSTGRES_PASSWORD", "")

	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
storage:
  provider: postgres
  password: ""
`), nil)
	require.NoError(t, err)
	assert.Equal(t, "", config.Storage.Config["password"])
}

func TestReadConfigAllowsEmptyCredentialEnvironmentVariableWithEmptySchemaYAMLValue(t *testing.T) {
	t.Setenv("LAMASSU_AUTHZ_CREDENTIALS_PKI_PASSWORD", "")

	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
credentials:
  pki:
    provider: postgres
    password: ""
`), nil)
	require.NoError(t, err)
	assert.Equal(t, "", config.Credentials["pki"].Config["password"])
}

func TestReadConfigRejectsEmptyCredentialEnvironmentVariableWithDefaultValue(t *testing.T) {
	t.Setenv("LAMASSU_POSTGRES_PASSWORD", "")
	type configWithStoragePassword struct {
		Storage struct {
			Password string `mapstructure:"password"`
		} `mapstructure:"storage"`
	}
	defaults := configWithStoragePassword{}
	defaults.Storage.Password = "default-pg-password"

	_, err := readConfig[configWithStoragePassword](writeCredentialConfig(t, `
storage:
  provider: postgres
`), &defaults)
	require.ErrorContains(t, err, "LAMASSU_POSTGRES_PASSWORD is set but empty")
}

func writeCredentialConfig(t *testing.T, config string) string {
	t.Helper()
	configPath := t.TempDir() + "/config.yml"
	require.NoError(t, os.WriteFile(configPath, []byte(config), 0600))
	return configPath
}

func TestReadConfigCredentialEnvironmentOverrides(t *testing.T) {
	t.Setenv("LAMASSU_POSTGRES_USERNAME", "env-pg-user")
	t.Setenv("LAMASSU_POSTGRES_PASSWORD", "env-pg-password")
	t.Setenv("LAMASSU_AMQP_USERNAME", "env-amqp-user")
	t.Setenv("LAMASSU_AMQP_PASSWORD", "env-amqp-password")
	t.Setenv("LAMASSU_SMTP_USERNAME", "env-smtp-user")
	t.Setenv("LAMASSU_SMTP_PASSWORD", "env-smtp-password")
	t.Setenv("LAMASSU_AUTHZ_DB_USERNAME", "env-authz-user")
	t.Setenv("LAMASSU_AUTHZ_DB_PASSWORD", "env-authz-password")
	t.Setenv("LAMASSU_AUTHZ_CREDENTIALS_PKI_USERNAME", "env-pki-user")
	t.Setenv("LAMASSU_AUTHZ_CREDENTIALS_PKI_PASSWORD", "env-pki-password")
	t.Setenv("LAMASSU_POSTGRES_HOSTNAME", "must-not-be-used")

	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
storage:
  provider: postgres
  hostname: yaml-host
  port: 5432
  username: yaml-pg-user
  password: yaml-pg-password
publisher_event_bus:
  provider: amqp
  hostname: yaml-host
  port: 5672
  basic_auth:
    enabled: true
    username: yaml-amqp-user
    password: yaml-amqp-password
smtp_server:
  host: yaml-smtp-host
  username: yaml-smtp-user
  password: yaml-smtp-password
authz_db:
  provider: postgres
  username: yaml-authz-user
  password: yaml-authz-password
credentials:
  pki:
    provider: postgres
    username: yaml-pki-user
    password: yaml-pki-password
`), nil)
	require.NoError(t, err)

	assert.Equal(t, "env-pg-user", config.Storage.Config["username"])
	assert.Equal(t, "env-pg-password", config.Storage.Config["password"])
	assert.Equal(t, "env-amqp-user", config.PublisherEventBus.Config["basic_auth"].(map[string]any)["username"])
	assert.Equal(t, "env-amqp-password", config.PublisherEventBus.Config["basic_auth"].(map[string]any)["password"])
	assert.Equal(t, "env-smtp-user", config.SMTPServer.Username)
	assert.Equal(t, "env-smtp-password", config.SMTPServer.Password)
	assert.Equal(t, "env-authz-user", config.AuthzDB.Config["username"])
	assert.Equal(t, "env-authz-password", config.AuthzDB.Config["password"])
	assert.Equal(t, "env-pki-user", config.Credentials["pki"].Config["username"])
	assert.Equal(t, "env-pki-password", config.Credentials["pki"].Config["password"])

	assert.Equal(t, "yaml-host", config.Storage.Config["hostname"])
	assert.Equal(t, 5432, config.Storage.Config["port"])
	assert.Equal(t, "yaml-host", config.PublisherEventBus.Config["hostname"])
	assert.Equal(t, "yaml-smtp-host", config.SMTPServer.Host)

	pg, err := DecodeStruct[testPostgresConfig](config.Storage.Config)
	require.NoError(t, err)
	assert.Equal(t, Password("env-pg-password"), pg.Password)

	amqp, err := DecodeStruct[testAMQPConfig](config.PublisherEventBus.Config)
	require.NoError(t, err)
	assert.Equal(t, Password("env-amqp-password"), amqp.BasicAuth.Password)
}

func TestReadConfigCredentialEnvironmentVariablesCanSupplyMissingValues(t *testing.T) {
	t.Setenv("LAMASSU_POSTGRES_PASSWORD", "env-pg-password")
	t.Setenv("LAMASSU_AMQP_PASSWORD", "env-amqp-password")
	t.Setenv("LAMASSU_SMTP_PASSWORD", "env-smtp-password")
	t.Setenv("LAMASSU_AUTHZ_DB_PASSWORD", "env-authz-password")
	t.Setenv("LAMASSU_AUTHZ_CREDENTIALS_PKI_PASSWORD", "env-pki-password")

	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
storage:
  provider: postgres
  hostname: yaml-host
  port: 5432
publisher_event_bus:
  provider: amqp
  hostname: yaml-host
  port: 5672
  basic_auth:
    enabled: true
smtp_server:
  host: yaml-smtp-host
authz_db:
  provider: postgres
credentials:
  pki:
    provider: postgres
`), nil)
	require.NoError(t, err)

	assert.Equal(t, "env-pg-password", config.Storage.Config["password"])
	assert.Equal(t, "env-amqp-password", config.PublisherEventBus.Config["basic_auth"].(map[string]any)["password"])
	assert.Equal(t, "env-smtp-password", config.SMTPServer.Password)
	assert.Equal(t, "env-authz-password", config.AuthzDB.Config["password"])
	assert.Equal(t, "env-pki-password", config.Credentials["pki"].Config["password"])
}

func TestReadConfigCredentialEnvironmentOverridesSubscriberBuses(t *testing.T) {
	t.Setenv("LAMASSU_AMQP_USERNAME", "env-amqp-user")
	t.Setenv("LAMASSU_AMQP_PASSWORD", "env-amqp-password")

	config, err := readConfig[struct {
		SubscriberEventBus    EventBusEngine `mapstructure:"subscriber_event_bus"`
		SubscriberDLQEventBus EventBusEngine `mapstructure:"subscriber_dlq_event_bus"`
	}](writeCredentialConfig(t, `
subscriber_event_bus:
  provider: amqp
  basic_auth:
    username: yaml-user
    password: yaml-password
subscriber_dlq_event_bus:
  provider: amqp
  basic_auth:
    username: yaml-user
    password: yaml-password
`), nil)
	require.NoError(t, err)

	for _, eventBus := range []EventBusEngine{config.SubscriberEventBus, config.SubscriberDLQEventBus} {
		auth := eventBus.Config["basic_auth"].(map[string]any)
		assert.Equal(t, "env-amqp-user", auth["username"])
		assert.Equal(t, "env-amqp-password", auth["password"])
	}
}

func TestReadConfigUnsetCredentialEnvironmentVariablesPreserveYAML(t *testing.T) {
	credentialEnvVars := []string{
		"LAMASSU_POSTGRES_USERNAME",
		"LAMASSU_POSTGRES_PASSWORD",
		"LAMASSU_AMQP_USERNAME",
		"LAMASSU_AMQP_PASSWORD",
		"LAMASSU_SMTP_USERNAME",
		"LAMASSU_SMTP_PASSWORD",
	}
	originalEnv := make(map[string]string, len(credentialEnvVars))
	originallySet := make(map[string]bool, len(credentialEnvVars))
	for _, envName := range credentialEnvVars {
		if value, ok := os.LookupEnv(envName); ok {
			originalEnv[envName] = value
			originallySet[envName] = true
		}
		require.NoError(t, os.Unsetenv(envName))
	}
	t.Cleanup(func() {
		for _, envName := range credentialEnvVars {
			if originallySet[envName] {
				assert.NoError(t, os.Setenv(envName, originalEnv[envName]))
			} else {
				assert.NoError(t, os.Unsetenv(envName))
			}
		}
	})

	config, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
storage:
  provider: postgres
  hostname: yaml-host
  port: 5432
  username: yaml-pg-user
  password: yaml-pg-password
publisher_event_bus:
  provider: amqp
  hostname: yaml-host
  port: 5672
  basic_auth:
    enabled: true
    username: yaml-amqp-user
    password: yaml-amqp-password
smtp_server:
  host: yaml-smtp-host
  username: yaml-smtp-user
  password: yaml-smtp-password
`), nil)
	require.NoError(t, err)

	assert.Equal(t, "yaml-pg-user", config.Storage.Config["username"])
	assert.Equal(t, "yaml-pg-password", config.Storage.Config["password"])
	assert.Equal(t, "yaml-amqp-user", config.PublisherEventBus.Config["basic_auth"].(map[string]any)["username"])
	assert.Equal(t, "yaml-amqp-password", config.PublisherEventBus.Config["basic_auth"].(map[string]any)["password"])
	assert.Equal(t, "yaml-smtp-user", config.SMTPServer.Username)
	assert.Equal(t, "yaml-smtp-password", config.SMTPServer.Password)
}

func TestReadConfigEmptyCredentialEnvironmentVariablesFailWhenYAMLValueExists(t *testing.T) {
	credentialEnvVars := []string{
		"LAMASSU_POSTGRES_USERNAME",
		"LAMASSU_POSTGRES_PASSWORD",
		"LAMASSU_AMQP_USERNAME",
		"LAMASSU_AMQP_PASSWORD",
		"LAMASSU_SMTP_USERNAME",
		"LAMASSU_SMTP_PASSWORD",
	}
	originalEnv := make(map[string]string, len(credentialEnvVars))
	originallySet := make(map[string]bool, len(credentialEnvVars))
	for _, envName := range credentialEnvVars {
		if value, ok := os.LookupEnv(envName); ok {
			originalEnv[envName] = value
			originallySet[envName] = true
		}
		require.NoError(t, os.Unsetenv(envName))
	}
	t.Cleanup(func() {
		for _, envName := range credentialEnvVars {
			if originallySet[envName] {
				assert.NoError(t, os.Setenv(envName, originalEnv[envName]))
			} else {
				assert.NoError(t, os.Unsetenv(envName))
			}
		}
	})

	t.Setenv("LAMASSU_POSTGRES_PASSWORD", "")
	t.Setenv("LAMASSU_AMQP_PASSWORD", "")
	t.Setenv("LAMASSU_SMTP_PASSWORD", "")

	_, err := readConfig[CredentialOverrideConfig](writeCredentialConfig(t, `
storage:
  provider: postgres
  hostname: yaml-host
  port: 5432
  username: yaml-pg-user
  password: yaml-pg-password
publisher_event_bus:
  provider: amqp
  hostname: yaml-host
  port: 5672
  basic_auth:
    enabled: true
    username: yaml-amqp-user
    password: yaml-amqp-password
smtp_server:
  host: yaml-smtp-host
  username: yaml-smtp-user
  password: yaml-smtp-password
`), nil)
	require.ErrorContains(t, err, "LAMASSU_POSTGRES_PASSWORD is set but empty")
}

type cryptoEngineOverrideConfig struct {
	Logs          Logging `mapstructure:"logs"`
	CryptoEngines struct {
		Engines []CryptoEngineConfig `mapstructure:"engines"`
	} `mapstructure:"crypto_engines"`
}

func (*cryptoEngineOverrideConfig) UsesCryptoEngineCredentialOverrides() bool { return true }

func TestLoadConfigPKCS11PINOverrides(t *testing.T) {
	t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, `
crypto_engines:
  engines:
    - id: hsm-prod.1
      type: pkcs11
      pin: yaml-pin
    - id: hsm-secondary
      type: pkcs11
    - id: hsm-inline
      type: pkcs11
      pin: inline-pin
    - id: fs
      type: filesystem
      pin: unrelated
    - id: hsm-ſ
      type: pkcs11
    - id: pinless
      type: pkcs11
`))
	t.Setenv("LAMASSU_PKCS11_PIN_HSM_PROD_1", "000987")
	t.Setenv("LAMASSU_PKCS11_PIN_HSM_SECONDARY", "secret-pin")
	t.Setenv("LAMASSU_PKCS11_PIN_HSM_INLINE", "")
	require.NoError(t, os.Unsetenv("LAMASSU_PKCS11_PIN_HSM_INLINE"))
	t.Setenv("LAMASSU_PKCS11_PIN_FS", "ignored")
	t.Setenv("LAMASSU_PKCS11_PIN_ABSENT", "ignored")
	t.Setenv("LAMASSU_PKCS11_PIN_HSM_S", "normalized-pin")
	t.Setenv("LAMASSU_PKCS11_PIN_PINLESS", "")
	require.NoError(t, os.Unsetenv("LAMASSU_PKCS11_PIN_PINLESS"))

	conf, err := LoadConfig[cryptoEngineOverrideConfig](nil)
	require.NoError(t, err)
	require.Len(t, conf.CryptoEngines.Engines, 6)
	for i, want := range []Password{"000987", "secret-pin", "inline-pin", "unrelated", "normalized-pin", ""} {
		adapter, err := (CryptoEngineConfigAdapter[struct {
			PIN Password `mapstructure:"pin"`
		}]{}).Marshal(conf.CryptoEngines.Engines[i])
		require.NoError(t, err)
		assert.Equal(t, want, adapter.Config.PIN)
	}
	dump, err := yaml.Marshal(conf)
	require.NoError(t, err)
	for _, pin := range []string{"000987", "secret-pin", "inline-pin", "yaml-pin", "normalized-pin"} {
		assert.NotContains(t, string(dump), pin)
	}
}

func TestLoadConfigRejectsInvalidPKCS11PINOverrides(t *testing.T) {
	for _, tc := range []struct {
		name, value, engines, message string
	}{
		{"empty with inline PIN", "", `
    - id: hsm-one
      type: pkcs11
      pin: yaml-pin
`, "is set but empty"},
		{"empty without inline PIN", "", `
    - id: hsm-one
      type: pkcs11
`, "is set but empty"},
		{"collision", "secret-pin", `
    - id: hsm-one
      type: pkcs11
    - id: hsm.one
      type: pkcs11
`, "same environment variable"},
		{"numeric PIN", "", `
    - id: hsm-inline
      type: pkcs11
      pin: 123987
`, "PIN must be a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, "crypto_engines:\n  engines:"+tc.engines))
			t.Setenv("LAMASSU_PKCS11_PIN_HSM_ONE", tc.value)
			t.Setenv("LAMASSU_PKCS11_PIN_HSM_INLINE", "")
			require.NoError(t, os.Unsetenv("LAMASSU_PKCS11_PIN_HSM_INLINE"))

			conf, err := LoadConfig[cryptoEngineOverrideConfig](nil)
			require.ErrorContains(t, err, tc.message)
			if tc.name != "numeric PIN" {
				assert.ErrorContains(t, err, "LAMASSU_PKCS11_PIN_HSM_ONE")
			}

			assert.NotContains(t, err.Error(), "yaml-pin")
			assert.NotContains(t, err.Error(), "secret-pin")
			assert.NotContains(t, err.Error(), "123987")
			assert.Nil(t, conf)
		})
	}
}

func TestLoadConfigIgnoresPKCS11PINForOtherServices(t *testing.T) {
	t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, `
logs:
  level: warn
crypto_engines:
  engines:
    - id: hsm-numeric
      type: pkcs11
      pin: 123987
    - id: hsm-empty
      type: pkcs11
`))
	t.Setenv("LAMASSU_PKCS11_PIN_HSM_NUMERIC", "")
	require.NoError(t, os.Unsetenv("LAMASSU_PKCS11_PIN_HSM_NUMERIC"))
	t.Setenv("LAMASSU_PKCS11_PIN_HSM_EMPTY", "")

	conf, err := LoadConfig[TestServiceConfig](nil)
	require.NoError(t, err)
	assert.Equal(t, LogLevel("warn"), conf.Logs.Level)
}

func TestLoadConfigRejectsEmptyPKCS11PINBeforeDecoding(t *testing.T) {
	t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, `
logs: invalid
crypto_engines:
  engines:
    - id: hsm-one
      type: pkcs11
`))
	t.Setenv("LAMASSU_PKCS11_PIN_HSM_ONE", "")

	conf, err := LoadConfig[cryptoEngineOverrideConfig](nil)
	require.ErrorContains(t, err, "LAMASSU_PKCS11_PIN_HSM_ONE is set but empty")
	assert.Nil(t, conf)
}

func TestLoadConfigAWSStaticEngineCredentialOverrides(t *testing.T) {
	path := writeCredentialConfig(t, `
crypto_engines:
  engines:
    - id: aws-prod.1
      type: aws_kms
      auth_method: static
      access_key_id: kms-key-id
      secret_access_key: kms-yaml-secret
      session_token: kms-yaml-token
    - id: aws-prod.2
      type: aws_secrets_manager
      auth_method: static
      access_key_id: secrets-key-id
      secret_access_key: secrets-yaml-secret
    - id: aws-default
      type: aws_kms
      auth_method: default
    - id: aws-role
      type: aws_secrets_manager
      auth_method: role
    - id: fs
      type: filesystem
      auth_method: static
`)
	t.Setenv("LAMASSU_AWS_SECRET_ACCESS_KEY_AWS_PROD_1", "kms-env-secret")
	t.Setenv("LAMASSU_AWS_SESSION_TOKEN_AWS_PROD_1", "")
	require.NoError(t, os.Unsetenv("LAMASSU_AWS_SESSION_TOKEN_AWS_PROD_1"))
	t.Setenv("LAMASSU_AWS_SECRET_ACCESS_KEY_AWS_PROD_2", "")
	require.NoError(t, os.Unsetenv("LAMASSU_AWS_SECRET_ACCESS_KEY_AWS_PROD_2"))
	t.Setenv("LAMASSU_AWS_SESSION_TOKEN_AWS_PROD_2", "secrets-env-token")
	t.Setenv("LAMASSU_AWS_SECRET_ACCESS_KEY_AWS_DEFAULT", "")
	t.Setenv("LAMASSU_AWS_SESSION_TOKEN_AWS_ROLE", "")
	t.Setenv("LAMASSU_AWS_SECRET_ACCESS_KEY_FS", "")

	conf, err := readConfig[cryptoEngineOverrideConfig](path, nil)
	require.NoError(t, err)
	require.Len(t, conf.CryptoEngines.Engines, 5)
	assert.Equal(t, "kms-key-id", conf.CryptoEngines.Engines[0].Config["access_key_id"])
	assert.Equal(t, Password("kms-env-secret"), conf.CryptoEngines.Engines[0].Config["secret_access_key"])
	assert.Equal(t, Password("kms-yaml-token"), conf.CryptoEngines.Engines[0].Config["session_token"])
	assert.Equal(t, "secrets-key-id", conf.CryptoEngines.Engines[1].Config["access_key_id"])
	assert.Equal(t, Password("secrets-yaml-secret"), conf.CryptoEngines.Engines[1].Config["secret_access_key"])
	assert.Equal(t, Password("secrets-env-token"), conf.CryptoEngines.Engines[1].Config["session_token"])
	assert.NotContains(t, conf.CryptoEngines.Engines[2].Config, "secret_access_key")
	assert.NotContains(t, conf.CryptoEngines.Engines[3].Config, "session_token")
	assert.NotContains(t, conf.CryptoEngines.Engines[4].Config, "secret_access_key")

	dump, err := yaml.Marshal(conf)
	require.NoError(t, err)
	for _, secret := range []string{"kms-env-secret", "kms-yaml-token", "secrets-yaml-secret", "secrets-env-token"} {
		assert.NotContains(t, string(dump), secret)
	}
}

func TestLoadConfigAWSStaticEngineCredentialOverrideWithNumericID(t *testing.T) {
	const config = `
crypto_engines:
  engines:
    - id: 12345
      type: aws_kms
      auth_method: static
      access_key_id: kms-key-id
      secret_access_key: yaml-secret
`
	t.Setenv("LAMASSU_AWS_SECRET_ACCESS_KEY_12345", "env-secret")
	t.Setenv("LAMASSU_AWS_SESSION_TOKEN_12345", "")
	require.NoError(t, os.Unsetenv("LAMASSU_AWS_SESSION_TOKEN_12345"))

	t.Run("uses decoded ID for override", func(t *testing.T) {
		t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, config))

		conf, err := LoadConfig[cryptoEngineOverrideConfig](nil)
		require.NoError(t, err)
		require.Len(t, conf.CryptoEngines.Engines, 1)
		engine := conf.CryptoEngines.Engines[0]
		assert.Equal(t, "12345", engine.ID)
		assert.Equal(t, Password("env-secret"), engine.Config["secret_access_key"])
	})

	t.Run("rejects duplicate decoded ID", func(t *testing.T) {
		t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, config+`
    - id: "12345"
      type: aws_secrets_manager
      auth_method: default
`))

		conf, err := LoadConfig[cryptoEngineOverrideConfig](nil)
		require.ErrorContains(t, err, `duplicate engine ID "12345"`)
		assert.ErrorContains(t, err, "LAMASSU_AWS_SECRET_ACCESS_KEY_12345")
		assert.Nil(t, conf)
	})
}

func TestLoadConfigRejectsInvalidAWSStaticEngineCredentialOverrides(t *testing.T) {
	const staticEngine = `
    - id: aws-one
      type: aws_kms
      auth_method: static
      access_key_id: kms-key-id
      secret_access_key: yaml-secret
`
	for _, tc := range []struct {
		name, env, value, extra, message string
	}{
		{"empty secret", "LAMASSU_AWS_SECRET_ACCESS_KEY_AWS_ONE", "", "", "is set but empty"},
		{"empty token", "LAMASSU_AWS_SESSION_TOKEN_AWS_ONE", "", "", "is set but empty"},
		{"numeric YAML token", "", "", `      session_token: 12345
`, "session_token must be a string"},
		{"map YAML engine ID", "", "", `
    - id: {x: y}
      type: aws_kms
      auth_method: static
`, "crypto engine at index 1: id must decode to a string"},
		{"normalized collision", "LAMASSU_AWS_SESSION_TOKEN_AWS_ONE", "env-secret", `
    - id: aws.one
      type: aws_secrets_manager
      auth_method: static
      access_key_id: secrets-key-id
      secret_access_key: yaml-secret
`, "same environment variable"},
		{"duplicate runtime ID", "LAMASSU_AWS_SECRET_ACCESS_KEY_AWS_ONE", "env-secret", `
    - id: aws-one
      type: aws_secrets_manager
      auth_method: default
`, "duplicate engine ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, "crypto_engines:\n  engines:"+staticEngine+tc.extra))
			for _, env := range []string{"LAMASSU_AWS_SECRET_ACCESS_KEY_AWS_ONE", "LAMASSU_AWS_SESSION_TOKEN_AWS_ONE"} {
				t.Setenv(env, "")
				require.NoError(t, os.Unsetenv(env))
			}
			if tc.env != "" {
				t.Setenv(tc.env, tc.value)
			}

			conf, err := LoadConfig[cryptoEngineOverrideConfig](nil)
			require.ErrorContains(t, err, tc.message)
			if tc.env != "" {
				assert.ErrorContains(t, err, tc.env)
			}
			assert.NotContains(t, err.Error(), "yaml-secret")
			assert.NotContains(t, err.Error(), "env-secret")
			assert.NotContains(t, err.Error(), "12345")
			assert.Nil(t, conf)
		})
	}
}

func TestLoadConfigAzureEngineClientSecretOverrides(t *testing.T) {
	path := writeCredentialConfig(t, `
crypto_engines:
  engines:
    - id: azure-prod.1
      type: azure_keyvault
      auth_method: secret
      tenant_id: yaml-tenant
      client_id: yaml-client
      client_secret: replaced-yaml-secret
    - id: 12345
      type: azure_keyvault_secrets
      auth_method: secret
    - id: azure-fallback
      type: azure_keyvault_secrets
      auth_method: secret
      client_secret: fallback-yaml-secret
    - id: azure-default
      type: azure_keyvault
      auth_method: default
    - id: azure-certificate
      type: azure_keyvault_secrets
      auth_method: certificate
    - id: azure-emulator
      type: azure_keyvault
      auth_method: emulator
`)
	t.Setenv("LAMASSU_AZURE_CLIENT_SECRET_AZURE_PROD_1", "keyvault-env-secret")
	t.Setenv("LAMASSU_AZURE_CLIENT_SECRET_12345", "secrets-env-secret")
	t.Setenv("LAMASSU_AZURE_CLIENT_SECRET_AZURE_FALLBACK", "")
	require.NoError(t, os.Unsetenv("LAMASSU_AZURE_CLIENT_SECRET_AZURE_FALLBACK"))
	t.Setenv("LAMASSU_AZURE_CLIENT_SECRET_AZURE_DEFAULT", "")
	t.Setenv("LAMASSU_AZURE_CLIENT_SECRET_AZURE_CERTIFICATE", "")
	t.Setenv("LAMASSU_AZURE_CLIENT_SECRET_AZURE_EMULATOR", "")

	conf, err := readConfig[cryptoEngineOverrideConfig](path, nil)
	require.NoError(t, err)
	engines := conf.CryptoEngines.Engines
	require.Len(t, engines, 6)
	assert.Equal(t, "yaml-tenant", engines[0].Config["tenant_id"])
	assert.Equal(t, "yaml-client", engines[0].Config["client_id"])
	assert.Equal(t, Password("keyvault-env-secret"), engines[0].Config["client_secret"])
	assert.Equal(t, "12345", engines[1].ID)
	assert.Equal(t, Password("secrets-env-secret"), engines[1].Config["client_secret"])
	assert.Equal(t, Password("fallback-yaml-secret"), engines[2].Config["client_secret"])
	for _, engine := range engines[3:] {
		assert.NotContains(t, engine.Config, "client_secret")
	}

	dump, err := yaml.Marshal(conf)
	require.NoError(t, err)
	for _, secret := range []string{"keyvault-env-secret", "secrets-env-secret", "fallback-yaml-secret"} {
		assert.NotContains(t, string(dump), secret)
	}
}

func TestLoadConfigRejectsInvalidAzureEngineClientSecretOverrides(t *testing.T) {
	const secretEngine = `
    - id: azure-one
      type: azure_keyvault
      auth_method: secret
`
	const envName = "LAMASSU_AZURE_CLIENT_SECRET_AZURE_ONE"
	for _, tc := range []struct {
		name, extra, message string
		setEnv               bool
		value                string
	}{
		{name: "empty override", message: envName + " is set but empty", setEnv: true, extra: "      client_secret: yaml-secret\n"},
		{name: "numeric YAML secret", message: "client_secret must be a string", extra: "      client_secret: 98765\n"},
		{name: "normalized collision", message: "same environment variable", setEnv: true, value: "env-secret", extra: `
    - id: azure.one
      type: azure_keyvault_secrets
      auth_method: secret
`},
		{name: "duplicate runtime ID", message: "duplicate engine ID", setEnv: true, value: "env-secret", extra: `
    - id: azure-one
      type: azure_keyvault_secrets
      auth_method: default
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LAMASSU_CONFIG_FILE", writeCredentialConfig(t, "crypto_engines:\n  engines:"+secretEngine+tc.extra))
			t.Setenv(envName, tc.value)
			if !tc.setEnv {
				require.NoError(t, os.Unsetenv(envName))
			}

			conf, err := LoadConfig[cryptoEngineOverrideConfig](nil)
			require.ErrorContains(t, err, tc.message)
			if tc.setEnv {
				assert.ErrorContains(t, err, envName)
			}
			assert.NotContains(t, err.Error(), "yaml-secret")
			assert.NotContains(t, err.Error(), "env-secret")
			assert.NotContains(t, err.Error(), "98765")
			assert.Nil(t, conf)
		})
	}
}

// Engine settings reach their engine through EventBusEngine.Config, a ",remain" map that keeps the raw YAML
// values, so a duration arrives as a string such as "90s". DecodeStruct must convert it the way viper does for
// top-level settings.
func TestDecodeStructParsesDurationStrings(t *testing.T) {
	type engineConfig struct {
		Nested struct {
			Interval time.Duration `mapstructure:"interval"`
		} `mapstructure:"nested"`
		Timeout time.Duration `mapstructure:"timeout"`
	}

	got, err := DecodeStruct[engineConfig](map[string]any{
		"timeout": "90s",
		"nested":  map[string]any{"interval": "1h30m"},
	})
	require.NoError(t, err)
	assert.Equal(t, 90*time.Second, got.Timeout)
	assert.Equal(t, 90*time.Minute, got.Nested.Interval)
}

func TestDecodeStructKeepsNumericDurations(t *testing.T) {
	type engineConfig struct {
		Timeout time.Duration `mapstructure:"timeout"`
	}

	got, err := DecodeStruct[engineConfig](map[string]any{"timeout": int64(time.Second)})
	require.NoError(t, err)
	assert.Equal(t, time.Second, got.Timeout)
}

func TestDecodeStructRejectsInvalidDurationStrings(t *testing.T) {
	type engineConfig struct {
		Timeout time.Duration `mapstructure:"timeout"`
	}

	_, err := DecodeStruct[engineConfig](map[string]any{"timeout": "soon"})
	assert.Error(t, err)
}
