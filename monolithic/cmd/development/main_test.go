package main

import (
	"errors"
	"testing"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/edition"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/subsystems"
)

func TestParseStorageOption(t *testing.T) {
	cases := map[string]StorageOption{
		"":           PostgresStorage,
		"postgres":   PostgresStorage,
		" Postgres ": PostgresStorage,
		"oracle":     OracleStorage,
		"ORACLE":     OracleStorage,
	}
	for input, want := range cases {
		got, err := parseStorageOption(input)
		if err != nil {
			t.Fatalf("parseStorageOption(%q) returned error: %v", input, err)
		}
		if got != want {
			t.Fatalf("parseStorageOption(%q) = %q, want %q", input, got, want)
		}
	}

	if _, err := parseStorageOption("couchdb"); err == nil {
		t.Fatal("parseStorageOption(\"couchdb\") should fail")
	}
}

func TestStorageOptionSubsystem(t *testing.T) {
	if got := PostgresStorage.subsystem(); got != subsystems.Postgres {
		t.Fatalf("postgres subsystem = %q", got)
	}
	if got := OracleStorage.subsystem(); got != subsystems.Oracle {
		t.Fatalf("oracle subsystem = %q", got)
	}
}

func TestBuildAuthzConfigPostgresUsesPerServiceSchemas(t *testing.T) {
	storage := cconfig.PluggableStorageEngine{
		Provider: cconfig.Postgres,
		Config:   map[string]any{"hostname": "localhost", "port": 5432},
	}

	cfg := buildAuthzConfig(true, storage, cconfig.EventBusEngine{}, cconfig.EventBusEngine{}, "", "", "", "", "")

	if cfg.AuthzDB.Config["database"] != "pki" || cfg.AuthzDB.Config["schema"] != "authz" {
		t.Fatalf("unexpected authz db config: %v", cfg.AuthzDB.Config)
	}
	if pki := cfg.Credentials["pki"].Config; pki["database"] != "pki" || pki["schema"] != "ca" {
		t.Fatalf("unexpected pki db config: %v", pki)
	}
	if _, ok := storage.Config["schema"]; ok {
		t.Fatal("buildAuthzConfig must not mutate the shared storage config")
	}
}

func TestBuildAuthzConfigOracleUsesConnectedUserSchema(t *testing.T) {
	storage := cconfig.PluggableStorageEngine{
		Provider: cconfig.Oracle,
		Config: map[string]any{
			"connect_string": "localhost:1521/FREEPDB1",
			"username":       "lamassu",
			"password":       cconfig.Password("secret"),
		},
	}

	cfg := buildAuthzConfig(true, storage, cconfig.EventBusEngine{}, cconfig.EventBusEngine{}, "", "", "", "", "")

	for name, db := range map[string]cconfig.PluggableStorageEngine{
		"authzdb": cfg.AuthzDB,
		"authz":   cfg.Credentials["authz"],
		"pki":     cfg.Credentials["pki"],
	} {
		if db.Provider != cconfig.Oracle {
			t.Fatalf("%s provider = %q, want oracle", name, db.Provider)
		}
		if _, ok := db.Config["database"]; ok {
			t.Fatalf("%s config must not carry a PostgreSQL database: %v", name, db.Config)
		}
		if _, ok := db.Config["schema"]; ok {
			t.Fatalf("%s config must not carry a PostgreSQL schema: %v", name, db.Config)
		}
		if db.Config["connect_string"] != "localhost:1521/FREEPDB1" {
			t.Fatalf("%s connect_string = %v", name, db.Config["connect_string"])
		}
	}
}

func TestStorageSubsystemForPostgres(t *testing.T) {
	storageSubsystem, err := storageSubsystemFor(PostgresStorage)
	if err != nil || storageSubsystem == nil {
		t.Fatalf("storageSubsystemFor(postgres) = %v, %v; want the Postgres subsystem", storageSubsystem, err)
	}
}

func TestStorageSubsystemForExplainsMissingEnterpriseStorage(t *testing.T) {
	if _, ok := subsystems.LookupSubsystemBuilder[subsystems.StorageSubsystem](subsystems.Oracle); ok {
		t.Skip("this build includes the Oracle storage subsystem")
	}

	_, err := storageSubsystemFor(OracleStorage)

	if !errors.Is(err, edition.ErrEnterpriseOnly) {
		t.Fatalf("storageSubsystemFor(oracle) error = %v, want ErrEnterpriseOnly", err)
	}
}
