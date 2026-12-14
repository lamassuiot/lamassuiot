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
	if isSensitiveConfigKey(key) {
		switch value := value.(type) {
		case string:
			return Password(value)
		case Password:
			return value
		}
	}
	return value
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
	case "password", "secret", "secret_access_key", "session_token", "client_secret", "pin", "key", "key_content":
		return true
	default:
		return false
	}
}
