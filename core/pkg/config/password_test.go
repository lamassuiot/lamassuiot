package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"
)

func TestPasswordMarshalText(t *testing.T) {
	p := Password("mysecretpassword")
	expected := "*************"

	marshaled, err := p.MarshalText()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if string(marshaled) != expected {
		t.Errorf("expected %s, got %s", expected, marshaled)
	}
}

func TestPasswordUnmarshalText(t *testing.T) {
	var p Password
	text := []byte("mysecretpassword")

	err := p.UnmarshalText(text)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if p != Password("mysecretpassword") {
		t.Errorf("expected mysecretpassword, got %s", p)
	}
}

func TestPasswordJSONRoundTrip(t *testing.T) {
	type wrapper struct {
		Secret Password `json:"secret"`
	}

	b, err := json.Marshal(wrapper{Secret: "mysecretpassword"})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	var decoded wrapper
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if decoded.Secret != Password("mysecretpassword") {
		t.Errorf("expected mysecretpassword, got %s (encoded as %s)", decoded.Secret, b)
	}
}

func TestPasswordStringRedactsValue(t *testing.T) {
	const secret = "mysecretpassword"

	if got := Password(secret).String(); got == secret {
		t.Fatalf("String must not expose the raw password")
	}
}

func TestDynamicConfigYAMLRedactsSensitiveValues(t *testing.T) {
	const secret = "dynamic-secret"
	config := PluggableStorageEngine{
		Provider: Postgres,
		Config: map[string]any{
			"hostname": "database",
			"password": secret,
			"nested":   map[string]any{"client_secret": secret},
		},
	}

	dump, err := yaml.Marshal(config)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if string(dump) == "" || strings.Contains(string(dump), secret) {
		t.Fatalf("YAML dump exposed a sensitive value: %s", dump)
	}
	if !strings.Contains(string(dump), "hostname: database") {
		t.Fatalf("YAML dump omitted useful diagnostics: %s", dump)
	}
}

func TestDynamicConfigDebugAndTraceLogsRedactSensitiveValues(t *testing.T) {
	const secret = "captured-log-secret"
	dump, err := yaml.Marshal(PluggableStorageEngine{
		Provider: Postgres,
		Config:   map[string]any{"hostname": "database", "password": secret},
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	for _, level := range []logrus.Level{logrus.DebugLevel, logrus.TraceLevel} {
		t.Run(level.String(), func(t *testing.T) {
			logger, hook := newTestLogger(level)
			logger.Debugf("loaded configuration:\n%s", dump)
			entry := hook.LastEntry()
			if entry == nil || !strings.Contains(entry.Message, "hostname: database") {
				t.Fatalf("debug diagnostics were not captured at %s", level)
			}
			if strings.Contains(entry.Message, secret) {
				t.Fatalf("captured log exposed sensitive value at %s: %s", level, entry.Message)
			}
		})
	}
}

func TestVaultConfigYAMLRedactsCredentials(t *testing.T) {
	const secretID = "vault-secret-id"
	const unsealKey = "vault-unseal-key"
	config := CryptoEngineConfig{
		ID:   "vault",
		Type: HashicorpVaultProvider,
		Config: map[string]any{
			"secret_id":        secretID,
			"auto_unseal_keys": []any{unsealKey},
			"mount_path":       "secret",
		},
	}

	dump, err := yaml.Marshal(config)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if strings.Contains(string(dump), secretID) || strings.Contains(string(dump), unsealKey) {
		t.Fatalf("YAML dump exposed Vault credentials: %s", dump)
	}
	if !strings.Contains(string(dump), "secret_id: '*************'") ||
		!strings.Contains(string(dump), "auto_unseal_keys:\n- '*************'") {
		t.Fatalf("YAML dump did not redact Vault credentials as expected: %s", dump)
	}
	if !strings.Contains(string(dump), "mount_path: secret") {
		t.Fatalf("YAML dump omitted useful Vault diagnostics: %s", dump)
	}
}

func TestSensitiveConfigListOfMapsRedactsNestedValues(t *testing.T) {
	const secret = "nested-list-secret"
	config := PluggableStorageEngine{
		Provider: Postgres,
		Config: map[string]any{
			"secret": []any{
				map[string]any{"client_secret": secret},
			},
		},
	}

	dump, err := yaml.Marshal(config)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if strings.Contains(string(dump), secret) {
		t.Fatalf("YAML dump exposed a nested sensitive value: %s", dump)
	}
	if !strings.Contains(string(dump), "client_secret: '*************'") {
		t.Fatalf("YAML dump did not redact the nested sensitive value: %s", dump)
	}
}

func TestRedactConfigValueCoversSensitiveCollectionTypes(t *testing.T) {
	const secret = "collection-secret"
	config := PluggableStorageEngine{
		Provider: Postgres,
		Config: map[string]any{
			"password": []string{secret},
			"secret":   []any{Password(secret), []string{secret}},
			"items":    []any{map[string]any{"client_secret": secret}},
			"hostname": "database",
		},
	}

	dump, err := yaml.Marshal(config)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if strings.Contains(string(dump), secret) {
		t.Fatalf("YAML dump exposed a sensitive value: %s", dump)
	}
	if !strings.Contains(string(dump), "password:\n- '*************'") ||
		!strings.Contains(string(dump), "hostname: database") {
		t.Fatalf("YAML dump did not preserve redacted values and diagnostics: %s", dump)
	}
}

func TestEventBusAndFSStorageYAMLRedactConfig(t *testing.T) {
	const secret = "config-secret"
	configs := []struct {
		name string
		dump any
	}{
		{
			name: "event bus",
			dump: EventBusEngine{
				Provider: Amqp,
				Config:   map[string]any{"password": secret, "hostname": "broker"},
			},
		},
		{
			name: "filesystem storage",
			dump: FSStorageConfig{
				ID:       "local",
				Type:     LocalFilesystem,
				Metadata: map[string]any{"client_secret": secret},
				Config:   map[string]any{"password": secret, "path": "/tmp/data"},
			},
		},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			dump, err := yaml.Marshal(tc.dump)
			if err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if strings.Contains(string(dump), secret) {
				t.Fatalf("YAML dump exposed a sensitive value: %s", dump)
			}
			switch tc.name {
			case "event bus":
				if !strings.Contains(string(dump), "password: '*************'") ||
					!strings.Contains(string(dump), "hostname: broker") {
					t.Fatalf("YAML dump did not preserve redacted values and diagnostics: %s", dump)
				}
			case "filesystem storage":
				if !strings.Contains(string(dump), "password: '*************'") ||
					!strings.Contains(string(dump), "client_secret: '*************'") ||
					!strings.Contains(string(dump), "path: /tmp/data") {
					t.Fatalf("YAML dump did not preserve redacted values and diagnostics: %s", dump)
				}
			}
		})
	}
}

func newTestLogger(level logrus.Level) (*logrus.Logger, *testHook) {
	logger := logrus.New()
	logger.SetLevel(level)
	hook := &testHook{}
	logger.AddHook(hook)
	return logger, hook
}

type testHook struct {
	entries []*logrus.Entry
}

func (h *testHook) Levels() []logrus.Level {
	return logrus.AllLevels
}

func (h *testHook) Fire(entry *logrus.Entry) error {
	h.entries = append(h.entries, entry)
	return nil
}

func (h *testHook) LastEntry() *logrus.Entry {
	if len(h.entries) == 0 {
		return nil
	}
	return h.entries[len(h.entries)-1]
}
