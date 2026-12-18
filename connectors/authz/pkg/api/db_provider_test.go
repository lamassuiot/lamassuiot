package api

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	authzconfig "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/dbprovider"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/edition"
	"github.com/pressly/goose/v3"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var errFakeOpen = errors.New("fake open")

// fakeDBProvider records how Authz calls it and fails to open, so the tests
// can check the delegation without a database.
type fakeDBProvider struct {
	purpose    *string
	gormLogger *logger.Interface
}

func (p fakeDBProvider) Open(_ *logrus.Entry, _ cconfig.PluggableStorageEngine, gormLogger logger.Interface, purpose string) (*gorm.DB, error) {
	*p.purpose = purpose
	*p.gormLogger = gormLogger
	return nil, errFakeOpen
}
func (fakeDBProvider) MigrationSchema(cfg map[string]any) (string, error) {
	return "fake_" + cfg["user"].(string), nil
}
func (fakeDBProvider) NewMigrator(*sql.DB, string) (*goose.Provider, error) { return nil, nil }
func (fakeDBProvider) Up(context.Context, *sql.DB, *goose.Provider, int64) ([]*goose.MigrationResult, error) {
	return nil, nil
}

func registerFakeDBProvider(t *testing.T) (purpose *string, gormLogger *logger.Interface) {
	t.Helper()
	purpose, gormLogger = new(string), new(logger.Interface)
	dbprovider.Register("fake-db-provider", fakeDBProvider{purpose: purpose, gormLogger: gormLogger})
	return purpose, gormLogger
}

func TestCreateAuthzDBConnectionDelegatesToRegisteredProvider(t *testing.T) {
	purpose, gormLogger := registerFakeDBProvider(t)

	_, err := CreateAuthzDBConnection(logrus.NewEntry(logrus.New()), cconfig.PluggableStorageEngine{Provider: "fake-db-provider"})

	if !errors.Is(err, errFakeOpen) {
		t.Fatalf("CreateAuthzDBConnection error = %v, want the provider's error", err)
	}
	if *purpose != "Authz database" {
		t.Fatalf("provider purpose = %q, want Authz database", *purpose)
	}
	if _, ok := (*gormLogger).(*GormLogger); !ok {
		t.Fatalf("provider GORM logger = %T, want the Authz GORM logger", *gormLogger)
	}
}

func TestCreateSchemaDBConnectionDelegatesToRegisteredProvider(t *testing.T) {
	purpose, _ := registerFakeDBProvider(t)

	_, err := CreateSchemaDBConnection(logrus.NewEntry(logrus.New()), cconfig.PluggableStorageEngine{Provider: "fake-db-provider"})

	if !errors.Is(err, errFakeOpen) {
		t.Fatalf("CreateSchemaDBConnection error = %v, want the provider's error", err)
	}
	if *purpose != "schema" {
		t.Fatalf("provider purpose = %q, want schema", *purpose)
	}
}

func TestCreateAuthzDBConnectionRejectsUnknownProvider(t *testing.T) {
	_, err := CreateAuthzDBConnection(logrus.NewEntry(logrus.New()), cconfig.PluggableStorageEngine{Provider: "mysql"})

	if err == nil || !strings.Contains(err.Error(), `unsupported Authz database provider "mysql" (supported: postgres`) {
		t.Fatalf("unknown provider error = %v", err)
	}
}

func TestAuthzDBSchemaDelegatesToRegisteredProvider(t *testing.T) {
	registerFakeDBProvider(t)

	schema, err := authzDBSchema(authzconfig.AuthzConfig{AuthzDB: cconfig.PluggableStorageEngine{
		Provider: "fake-db-provider",
		Config:   map[string]any{"user": "alice"},
	}})

	if err != nil || schema != "fake_alice" {
		t.Fatalf("authzDBSchema = %q, %v; want the provider's schema", schema, err)
	}
}

func TestAuthzExplainsMissingEnterpriseProvider(t *testing.T) {
	if _, ok := dbprovider.Lookup("oracle"); ok {
		t.Skip("this build includes the Oracle Authz database provider")
	}
	log := logrus.NewEntry(logrus.New())
	cfg := cconfig.PluggableStorageEngine{Provider: "oracle", Config: map[string]any{}}

	_, err := CreateAuthzDBConnection(log, cfg)
	if !errors.Is(err, edition.ErrEnterpriseOnly) {
		t.Errorf("CreateAuthzDBConnection(oracle) error = %v, want ErrEnterpriseOnly", err)
	}
	_, err = CreateSchemaDBConnection(log, cfg)
	if !errors.Is(err, edition.ErrEnterpriseOnly) {
		t.Errorf("CreateSchemaDBConnection(oracle) error = %v, want ErrEnterpriseOnly", err)
	}
	_, err = authzDBSchema(authzconfig.AuthzConfig{AuthzDB: cfg})
	if !errors.Is(err, edition.ErrEnterpriseOnly) {
		t.Errorf("authzDBSchema(oracle) error = %v, want ErrEnterpriseOnly", err)
	}
}
