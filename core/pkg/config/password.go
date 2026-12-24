package config

import (
	"encoding/json"
	"log/slog"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/redaction"
)

// Password is redacted when rendered as text (config dumps, logs) but keeps its
// value in JSON, so it survives being stored and read back as part of a model.
type Password string

func (Password) LogValue() slog.Value { return slog.StringValue(redaction.Mask) }

func (p Password) MarshalText() ([]byte, error) {
	return []byte(redaction.Mask), nil
}

func (p *Password) UnmarshalText(text []byte) error {
	*p = Password(text)
	return nil
}

func (p Password) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(p))
}
