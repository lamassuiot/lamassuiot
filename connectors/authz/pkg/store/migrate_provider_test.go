package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/dbprovider"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/edition"
	"github.com/pressly/goose/v3"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var errFakeMigrator = errors.New("fake migrator")

// fakeMigrationProvider records the schema it is asked to migrate and fails,
// so the tests can check the delegation without a database.
type fakeMigrationProvider struct{ schema *string }

func (fakeMigrationProvider) Open(*logrus.Entry, cconfig.PluggableStorageEngine, logger.Interface, string) (*gorm.DB, error) {
	return nil, nil
}
func (fakeMigrationProvider) MigrationSchema(map[string]any) (string, error) { return "", nil }
func (p fakeMigrationProvider) NewMigrator(_ *sql.DB, schema string) (*goose.Provider, error) {
	*p.schema = schema
	return nil, errFakeMigrator
}
func (fakeMigrationProvider) Up(context.Context, *sql.DB, *goose.Provider, int64) ([]*goose.MigrationResult, error) {
	return nil, nil
}

func TestRunMigrationCommandDelegatesToRegisteredProvider(t *testing.T) {
	var schema string
	dbprovider.Register("fake-migration-provider", fakeMigrationProvider{schema: &schema})

	err := RunMigrationCommandForProvider(context.Background(), nil, "authz_schema", "up", nil, "Fake-Migration-Provider", logrus.NewEntry(logrus.New()))

	if !errors.Is(err, errFakeMigrator) {
		t.Fatalf("RunMigrationCommandForProvider error = %v, want the provider's error", err)
	}
	if schema != "authz_schema" {
		t.Fatalf("provider migrator schema = %q, want authz_schema", schema)
	}
}

func TestRunMigrationCommandRejectsUnknownProvider(t *testing.T) {
	err := RunMigrationCommandForProvider(context.Background(), nil, "", "up", nil, "mysql", logrus.NewEntry(logrus.New()))

	if err == nil || !strings.Contains(err.Error(), `unsupported Authz migration provider "mysql" (supported: postgres`) {
		t.Fatalf("unknown provider error = %v", err)
	}
}

func TestOracleProviderIsRegistered(t *testing.T) {
	if _, ok := dbprovider.Lookup("oracle"); !ok {
		t.Fatal("the Oracle Authz database provider is not registered")
	}
	if _, ok := dbprovider.ListFiltersFor("oracle"); !ok {
		t.Fatal("the Oracle Authz list filters are not registered")
	}
}

func TestOracleMigratorRejectsASchema(t *testing.T) {
	p, _ := dbprovider.Lookup("oracle")
	if p == nil {
		t.Fatal("the Oracle Authz database provider is not registered")
	}
	_, err := p.NewMigrator(nil, "authz")
	if err == nil || !strings.Contains(err.Error(), "schema must be empty") {
		t.Fatalf("Oracle migrator with a schema error = %v", err)
	}
}

func TestRunMigrationCommandExplainsMissingEnterpriseProvider(t *testing.T) {
	if _, ok := dbprovider.Lookup("oracle"); ok {
		t.Skip("this build includes the Oracle Authz database provider")
	}

	err := RunMigrationCommandForProvider(context.Background(), nil, "", "up", nil, "oracle", logrus.NewEntry(logrus.New()))

	if !errors.Is(err, edition.ErrEnterpriseOnly) {
		t.Fatalf("RunMigrationCommandForProvider(oracle) error = %v, want ErrEnterpriseOnly", err)
	}
}
