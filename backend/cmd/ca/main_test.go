package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartupConfigLog(t *testing.T) {
	const childEnv = "LAMASSU_TEST_CA_STARTUP"
	if os.Getenv(childEnv) == "1" {
		main()
		return
	}

	for _, tt := range []struct{ level, eventBusEnabled string }{{"debug", "true"}, {"trace", "false"}} {
		t.Run(tt.level, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			cfg := `logs:
  level: ` + tt.level + `
server:
  protocol: http
  port: 32123
  read_timeout: 12s
openapi:
  enabled: true
otel:
  metrics:
    enabled: true
    interval_in_millis: 12000
certificate_monitoring_job:
  enabled: true
  frequency: 1h
allow_cascade_delete: true
storage:
  provider: postgres
  hostname: test-provider-detail
  password: test-known-credential
  future_option: test-unknown-credential
publisher_event_bus:
  enabled: ` + tt.eventBusEnabled + `
  provider: amqp
  future_option: test-event-bus-credential
kms_client:
  auth_mode: mtls
  hostname: kms.example
  jwt_options:
    oidc_client_secret: test-typed-credential
  apikey_options:
    key: test-api-key
  mtls_options:
    cert_file: ` + filepath.Join(filepath.Dir(path), "missing.crt") + `
authz_client:
  auth_mode: noauth
  hostname: authz.example
  mtls_options:
    key_file: "-----BEGIN PRIVATE KEY----- test-legacy-mtls-key"
    key_content: test-mtls-key
`
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}

			// A missing mTLS certificate stops startup before it opens any connections.
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStartupConfigLog$")
			cmd.Env = append(os.Environ(), childEnv+"=1", "LAMASSU_CONFIG_FILE="+path, "LAMASSU_POSTGRES_PASSWORD=test-known-credential")
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			text := string(output)
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(text, "could not build HTTP KMS Client") {
				t.Fatalf("expected startup to stop at KMS client setup, got %v:\n%s", err, text)
			}
			for _, omitted := range []string{"test-known-credential", "test-unknown-credential", "test-event-bus-credential", "test-typed-credential", "test-api-key", "test-mtls-key", "test-legacy-mtls-key", "test-provider-detail"} {
				if strings.Contains(text, omitted) {
					t.Errorf("startup log exposed fixture %q", omitted)
				}
			}
			for _, diagnostic := range []string{
				"startup configuration loaded:",
				"logs:\n  level: " + tt.level,
				"port: 32123",
				"protocol: http",
				"readtimeout: 12s",
				"openapi:\n  enabled: true",
				"intervalinmillis: 12000",
				"certificate_monitoring_job:\n  enabled: true\n  frequency: 1h",
				"storage:\n  enabled: true\n  provider: postgres",
				"publisher_event_bus:\n  enabled: " + tt.eventBusEnabled + "\n  provider: amqp",
				"authmode: mtls",
				"hostname: kms.example",
				"hostname: authz.example",
				"clientsecret: '*************'",
				"key: '*************'",
				"key_file: '*************'",
				"key_content: '*************'",
				"allow_cascade_delete: true",
			} {
				if !strings.Contains(text, diagnostic) {
					t.Errorf("startup log omitted diagnostic %q", diagnostic)
				}
			}
		})
	}
}
