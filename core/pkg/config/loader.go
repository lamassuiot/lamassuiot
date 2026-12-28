package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

// DecodeStruct decodes a raw settings map, such as EventBusEngine.Config, into E. Duration fields accept the
// strings viper accepts for top-level settings ("90s", "15m"), because ",remain" maps keep raw YAML values.
func DecodeStruct[E any](source any) (E, error) {
	var target E
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook: mapstructure.StringToTimeDurationHookFunc(),
		Result:     &target,
	})
	if err == nil {
		err = decoder.Decode(source)
	}
	if err != nil {
		var zero E
		return zero, fmt.Errorf("could not decode struct: %w", err)
	}
	return target, nil
}

func EncodeStruct[E any](source E) (map[string]any, error) {
	var target map[string]any
	err := mapstructure.Decode(source, &target)
	if err != nil {
		return nil, fmt.Errorf("could not decode struct: %w", err)
	}
	return target, nil
}

type credentialEnvBinding struct {
	configKey string
	envName   string
}

// credentialEnvBindings is the allowlist of fixed credential paths that may
// be overridden by the process environment. Keep this explicit: enabling
// AutomaticEnv would also expose non-secret configuration to implicit
// overrides.
var credentialEnvBindings = []credentialEnvBinding{
	{configKey: "storage::username", envName: "LAMASSU_POSTGRES_USERNAME"},
	{configKey: "storage::password", envName: "LAMASSU_POSTGRES_PASSWORD"},
	{configKey: "authz_db::username", envName: "LAMASSU_AUTHZ_DB_USERNAME"},
	{configKey: "authz_db::password", envName: "LAMASSU_AUTHZ_DB_PASSWORD"},
	{configKey: "publisher_event_bus::basic_auth::username", envName: "LAMASSU_AMQP_USERNAME"},
	{configKey: "publisher_event_bus::basic_auth::password", envName: "LAMASSU_AMQP_PASSWORD"},
	{configKey: "subscriber_event_bus::basic_auth::username", envName: "LAMASSU_AMQP_USERNAME"},
	{configKey: "subscriber_event_bus::basic_auth::password", envName: "LAMASSU_AMQP_PASSWORD"},
	{configKey: "subscriber_dlq_event_bus::basic_auth::username", envName: "LAMASSU_AMQP_USERNAME"},
	{configKey: "subscriber_dlq_event_bus::basic_auth::password", envName: "LAMASSU_AMQP_PASSWORD"},
	{configKey: "smtp_server::username", envName: "LAMASSU_SMTP_USERNAME"},
	{configKey: "smtp_server::password", envName: "LAMASSU_SMTP_PASSWORD"},
}

var dynamicCredentialFields = []string{"username", "password"}

type credentialEnvError struct {
	err error
}

func (e *credentialEnvError) Error() string {
	return e.err.Error()
}

func (e *credentialEnvError) Unwrap() error {
	return e.err
}

func rejectEmptyCredentialEnv(vp *viper.Viper, configKey, envName string) error {
	if value, exists := os.LookupEnv(envName); exists && value == "" && vp.GetString(configKey) != "" {
		return fmt.Errorf("credential environment variable %s is set but empty while configuration key %s has a value", envName, configKey)
	}
	return nil
}

func credentialSchemaEnvPart(schema string) string {
	return strings.ToUpper(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, schema))
}

func bindCredentialEnv(vp *viper.Viper) error {
	for _, binding := range credentialEnvBindings {
		if err := vp.BindEnv(binding.configKey, binding.envName); err != nil {
			return fmt.Errorf("could not bind environment variable %s to %s: %w", binding.envName, binding.configKey, err)
		}
		if err := rejectEmptyCredentialEnv(vp, binding.configKey, binding.envName); err != nil {
			return err
		}
	}

	credentials := vp.GetStringMap("credentials")
	envNames := make(map[string]string, len(credentials))
	for schema := range credentials {
		envPart := credentialSchemaEnvPart(schema)
		envPrefix := "LAMASSU_AUTHZ_CREDENTIALS_" + envPart
		if previousSchema, exists := envNames[envPart]; exists && previousSchema != schema {
			if credentialSchemaEnvIsSet(envPrefix) {
				return fmt.Errorf("authz credential schemas %q and %q produce the same environment variable name %s", previousSchema, schema, envPrefix)
			}
			log.Warnf("authz credential schemas %q and %q produce the same environment variable name %s; YAML values will be used until that environment variable is set", previousSchema, schema, envPrefix)
		}
		envNames[envPart] = schema

		for _, field := range dynamicCredentialFields {
			key := "credentials::" + schema + "::" + field
			env := envPrefix + "_" + strings.ToUpper(field)
			if err := vp.BindEnv(key, env); err != nil {
				return fmt.Errorf("could not bind environment variable %s to %s: %w", env, key, err)
			}
			if err := rejectEmptyCredentialEnv(vp, key, env); err != nil {
				return err
			}
		}
	}

	return nil
}

func credentialSchemaEnvIsSet(envPrefix string) bool {
	for _, field := range dynamicCredentialFields {
		if _, exists := os.LookupEnv(envPrefix + "_" + strings.ToUpper(field)); exists {
			return true
		}
	}
	return false
}

type cryptoEngineCredentialOverrideConfig interface {
	UsesCryptoEngineCredentialOverrides() bool
}

func applyCryptoEngineCredentialEnv(vp *viper.Viper) error {
	const enginesKey = "crypto_engines::engines"
	engines, ok := vp.Get(enginesKey).([]any)
	if !ok {
		return nil
	}
	// Viper treats lists as whole values, so apply overrides to a copy of the list.
	engines = slices.Clone(engines)
	ids, idCounts, err := decodeCryptoEngineIDs(engines)
	if err != nil {
		return err
	}
	overrides := make(map[string]string)
	changed := false
	for i, entry := range engines {
		engine, ok := entry.(map[string]any)
		if !ok {
			continue
		}

		id := ids[i]
		resolved, err := resolveCryptoEngineCredentials(id, engine, idCounts[id] > 1, overrides)
		if err != nil {
			return err
		}
		if resolved != nil {
			engines[i] = resolved
			changed = true
		}
	}
	if changed {
		vp.Set(enginesKey, engines)
	}
	return nil
}

func decodeCryptoEngineIDs(engines []any) ([]string, map[string]int, error) {
	ids := make([]string, len(engines))
	counts := make(map[string]int, len(engines))
	for i, entry := range engines {
		engine, _ := entry.(map[string]any)
		rawID := engine["id"]
		// Match Viper's weak decoding of CryptoEngineConfig.ID for override lookup and duplicate detection.
		if err := mapstructure.WeakDecode(rawID, &ids[i]); err != nil {
			return nil, nil, fmt.Errorf("crypto engine at index %d: id must decode to a string (got %T)", i, rawID)
		}
		counts[ids[i]]++
	}
	return ids, counts, nil
}

func resolveCryptoEngineCredentials(id string, engine map[string]any, duplicateID bool, overrides map[string]string) (map[string]any, error) {
	switch engine["type"] {
	case string(PKCS11Provider):
		pinID, _ := engine["id"].(string)
		pin, hasPIN, err := resolvePKCS11PIN(pinID, engine["pin"], overrides)
		if err != nil || !hasPIN {
			return nil, err
		}
		resolved := maps.Clone(engine)
		resolved["pin"] = pin
		return resolved, nil
	case string(AWSKMSProvider), string(AWSSecretsManagerProvider):
		if engine["auth_method"] == "static" {
			return resolveCloudEngineCredentials(id, engine, duplicateID, overrides, "AWS", "secret_access_key", "session_token")
		}
	case string(AzureKeyVaultProvider), string(AzureKeyVaultSecretsProvider):
		if engine["auth_method"] == "secret" {
			return resolveCloudEngineCredentials(id, engine, duplicateID, overrides, "Azure", "client_secret")
		}
	}
	return nil, nil
}

func resolveCloudEngineCredentials(id string, engine map[string]any, duplicateID bool, overrides map[string]string, provider string, fields ...string) (map[string]any, error) {
	envPrefix := "LAMASSU_" + strings.ToUpper(provider) + "_"
	envID := credentialSchemaEnvPart(strings.ToUpper(id))
	var resolved map[string]any
	for _, field := range fields {
		envName := envPrefix + strings.ToUpper(field) + "_" + envID
		value, set, err := resolveCloudEngineCredentialEnv(id, envName, provider, duplicateID, overrides)
		if err != nil {
			return nil, err
		}
		raw := engine[field]
		if set {
			raw = value
		}
		switch value := raw.(type) {
		case nil, Password:
			continue
		case string:
			if resolved == nil {
				resolved = maps.Clone(engine)
			}
			resolved[field] = Password(value)
		default:
			return nil, fmt.Errorf("%s engine %q: %s must be a string", provider, id, field)
		}
	}
	return resolved, nil
}

func resolveCloudEngineCredentialEnv(id, envName, provider string, duplicateID bool, overrides map[string]string) (string, bool, error) {
	value, set := os.LookupEnv(envName)
	if id == "" || !set {
		return "", false, nil
	}
	if duplicateID {
		return "", false, fmt.Errorf("duplicate engine ID %q for %s credential environment variable %s", id, provider, envName)
	}
	if previousID, exists := overrides[envName]; exists {
		return "", false, fmt.Errorf("%s engines %q and %q use the same environment variable %s", provider, previousID, id, envName)
	}
	overrides[envName] = id
	if value == "" {
		return "", false, fmt.Errorf("credential environment variable %s is set but empty for %s engine %q", envName, provider, id)
	}
	return value, true, nil
}

func resolvePKCS11PIN(id string, rawPIN any, overrides map[string]string) (Password, bool, error) {
	envName := "LAMASSU_PKCS11_PIN_" + credentialSchemaEnvPart(strings.ToUpper(id))
	if envPIN, set := os.LookupEnv(envName); id != "" && set {
		if previousID, exists := overrides[envName]; exists {
			return "", false, fmt.Errorf("PKCS#11 engines %q and %q use the same environment variable %s", previousID, id, envName)
		}
		overrides[envName] = id
		if envPIN == "" {
			return "", false, fmt.Errorf("credential environment variable %s is set but empty for PKCS#11 engine %q", envName, id)
		}
		return Password(envPIN), true, nil
	}
	pin, hasPIN := rawPIN.(string)
	if rawPIN != nil && !hasPIN {
		return "", false, fmt.Errorf("PKCS#11 engine %q: PIN must be a string", id)
	}
	return Password(pin), hasPIN, nil
}

func readConfig[E any](configFilePath string, defaults *E) (*E, error) {
	vp := viper.NewWithOptions(viper.KeyDelimiter("::"))
	defaultsMap := map[string]any{}

	if defaults != nil {
		mapstructure.Decode(defaults, &defaultsMap)

		for key, value := range defaultsMap {
			if value != nil && value != "" {
				vp.SetDefault(key, value)
			}

		}
	}

	vp.SetConfigFile(configFilePath)
	if err := vp.ReadInConfig(); err != nil {
		// This error is not raised by viper when the file is not found when using SetConfigFile.
		// Check PR https://github.com/spf13/viper/pull/1803
		/* if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			// Config file not found; ignore error if desired
			return nil, fmt.Errorf("config file not found: %s", err)
		}

		} else { */
		// Config file was found but another error was produced
		return nil, fmt.Errorf("error while processing config file: %w", err)
		// }
	}

	if err := bindCredentialEnv(vp); err != nil {
		return nil, fmt.Errorf("could not configure credential environment overrides: %w", &credentialEnvError{err: err})
	}

	var config E
	if cfg, ok := any(&config).(cryptoEngineCredentialOverrideConfig); ok && cfg.UsesCryptoEngineCredentialOverrides() {
		if err := applyCryptoEngineCredentialEnv(vp); err != nil {
			return nil, fmt.Errorf("could not configure credential environment overrides: %w", &credentialEnvError{err: err})
		}
	}
	err := vp.Unmarshal(&config)
	if err != nil {
		return nil, fmt.Errorf("could not unmarshal config: %w", err)
	}

	return &config, nil
}

func LoadConfig[E any](defaults *E) (*E, error) {
	var err error
	var conf *E

	configFileEnvVar := "LAMASSU_CONFIG_FILE"
	configFileEnv := os.Getenv(configFileEnvVar)
	loadStandardPaths := true

	if configFileEnv != "" {
		loadStandardPaths = false
		log.Infof("loading config file from %s", configFileEnv)
		conf, err = readConfig[E](configFileEnv, defaults)

		if err != nil {
			var credentialErr *credentialEnvError
			if errors.As(err, &credentialErr) {
				return nil, err
			}
			log.Warnf("failed to load config file specified in ENV '%s' variable. will try to load from standard paths: %s", configFileEnvVar, err)
			loadStandardPaths = true
		}
	} else {
		log.Infof("ENV '%s' variable not set, will try to load from standard paths", configFileEnvVar)
	}

	if loadStandardPaths {
		conf, err = readConfig[E]("/etc/lamassuiot/config.yml", defaults)
	}
	if err != nil {
		return nil, err
	}

	return conf, nil
}
