package config

import "encoding/json"

// Password is redacted when rendered as text (config dumps, logs) but keeps its
// value in JSON, so it survives being stored and read back as part of a model.
type Password string

func (p Password) String() string {
	return "*************"
}

func (p Password) MarshalText() ([]byte, error) {
	return []byte(p.String()), nil
}

func (p *Password) UnmarshalText(text []byte) error {
	*p = Password(text)
	return nil
}

func (p Password) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(p))
}

func redactConfigValue(key string, value any) any {
	if isSensitiveConfigKey(key) {
		switch value := value.(type) {
		case string:
			return Password(value)
		case []string:
			redacted := make([]Password, len(value))
			for i, item := range value {
				redacted[i] = Password(item)
			}
			return redacted
		case []any:
			redacted := make([]any, len(value))
			for i, item := range value {
				redacted[i] = redactSensitiveConfigValue(item)
			}
			return redacted
		case Password:
			return value
		}
	}
	if nested, ok := value.(map[string]any); ok {
		return redactConfigMap(nested)
	}
	if nested, ok := value.([]any); ok {
		redacted := make([]any, len(nested))
		for i, item := range nested {
			redacted[i] = redactConfigValue("", item)
		}
		return redacted
	}
	return value
}

func redactSensitiveConfigValue(value any) any {
	switch value := value.(type) {
	case string:
		return Password(value)
	case Password:
		return value
	case map[string]any:
		return redactConfigMap(value)
	case []any:
		redacted := make([]any, len(value))
		for i, item := range value {
			redacted[i] = redactSensitiveConfigValue(item)
		}
		return redacted
	case []string:
		redacted := make([]Password, len(value))
		for i, item := range value {
			redacted[i] = Password(item)
		}
		return redacted
	default:
		return value
	}
}

func redactConfigMap(values map[string]any) map[string]any {
	redacted := make(map[string]any, len(values))
	for key, value := range values {
		redacted[key] = redactConfigValue(key, value)
	}
	return redacted
}

func isSensitiveConfigKey(key string) bool {
	switch key {
	case "password", "secret", "secret_access_key", "session_token", "client_secret", "secret_id", "auto_unseal_keys", "pin", "key", "key_content":
		return true
	default:
		return false
	}
}
