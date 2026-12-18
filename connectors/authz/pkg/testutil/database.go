package testutil

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/dockerrunner"
	"github.com/ory/dockertest/v4"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	StorageProviderEnv = "LAMASSU_TEST_STORAGE_PROVIDER"
	defaultUser        = "postgres"
	defaultPassword    = "test"
	defaultDBName      = "authz_db"
)

// DatabaseContainer is an isolated database used by Authz integration tests.
// PostgreSQL is the default; set LAMASSU_TEST_STORAGE_PROVIDER to run these
// tests against a provider registered with RegisterTestDatabase.
type DatabaseContainer struct {
	DB      *gorm.DB
	cleanup func() error
	closeDB bool
}

// NewDatabaseContainer wraps a test database opened by a registered provider.
// cleanup runs once from Cleanup; with closeDB, Cleanup also closes db.
func NewDatabaseContainer(db *gorm.DB, cleanup func() error, closeDB bool) *DatabaseContainer {
	return &DatabaseContainer{DB: db, cleanup: cleanup, closeDB: closeDB}
}

// TestDatabase starts the test databases of a provider other than PostgreSQL.
type TestDatabase struct {
	// Run returns a database with the fixture at fixturePath applied, or an
	// empty one when fixturePath is "".
	Run func(fixturePath string) (*DatabaseContainer, error)
	// Cleanup, when set, releases what Run shared across the package's tests.
	Cleanup func() error
}

var (
	testDatabasesMu sync.RWMutex
	testDatabases   = map[string]TestDatabase{}
)

// RegisterTestDatabase makes db available under the provider name selected
// by LAMASSU_TEST_STORAGE_PROVIDER.
func RegisterTestDatabase(provider string, db TestDatabase) {
	testDatabasesMu.Lock()
	defer testDatabasesMu.Unlock()
	testDatabases[strings.ToLower(strings.TrimSpace(provider))] = db
}

func lookupTestDatabase(provider string) (TestDatabase, error) {
	testDatabasesMu.RLock()
	defer testDatabasesMu.RUnlock()
	db, ok := testDatabases[provider]
	if !ok {
		return TestDatabase{}, fmt.Errorf("unsupported Authz test storage provider %q: register it with RegisterTestDatabase", provider)
	}
	return db, nil
}

// CleanupTestDatabases releases the databases that registered providers
// shared across the package's tests. Call it from TestMain after m.Run.
func CleanupTestDatabases() error {
	testDatabasesMu.RLock()
	defer testDatabasesMu.RUnlock()
	var errs []error
	for _, db := range testDatabases {
		if db.Cleanup != nil {
			errs = append(errs, db.Cleanup())
		}
	}
	return errors.Join(errs...)
}

func (c *DatabaseContainer) Cleanup() error {
	if c == nil || c.cleanup == nil {
		return nil
	}
	if c.closeDB && c.DB != nil {
		if sqlDB, err := c.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	}
	return c.cleanup()
}

func StorageProvider() string {
	provider := strings.ToLower(strings.TrimSpace(os.Getenv(StorageProviderEnv)))
	if provider == "" {
		return "postgres"
	}
	return provider
}

// RunWithMigration starts the selected database, loads the matching fixture,
// and returns a GORM connection. A provider other than PostgreSQL loads the
// corresponding file with a .<provider>.sql suffix.
func RunWithMigration(migrationPath string) (*DatabaseContainer, error) {
	provider := StorageProvider()
	if provider == "postgres" || provider == "postgresql" {
		return runPostgresWithMigration(migrationPath)
	}
	db, err := lookupTestDatabase(provider)
	if err != nil {
		return nil, err
	}
	fixturePath := strings.TrimSuffix(migrationPath, ".sql") + "." + provider + ".sql"
	if _, err := os.Stat(fixturePath); err != nil {
		return nil, fmt.Errorf("%s test fixture %q is required: %w", provider, fixturePath, err)
	}
	return db.Run(fixturePath)
}

// RunEmpty starts an empty database for tests that apply Authz migrations.
func RunEmpty() (*DatabaseContainer, error) {
	provider := StorageProvider()
	if provider == "postgres" || provider == "postgresql" {
		return runPostgresWithMigration("")
	}
	db, err := lookupTestDatabase(provider)
	if err != nil {
		return nil, err
	}
	return db.Run("")
}

func runPostgresWithMigration(migrationPath string) (*DatabaseContainer, error) {
	options := []dockertest.RunOption{
		dockertest.WithTag("15-alpine"),
		dockertest.WithEnv([]string{
			fmt.Sprintf("POSTGRES_USER=%s", defaultUser),
			fmt.Sprintf("POSTGRES_PASSWORD=%s", defaultPassword),
			fmt.Sprintf("POSTGRES_DB=%s", defaultDBName),
		}),
	}
	if migrationPath != "" {
		migrationContent, err := os.ReadFile(migrationPath)
		if err != nil {
			return nil, fmt.Errorf("read PostgreSQL test fixture: %w", err)
		}
		pwd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("get working directory: %w", err)
		}
		testdataDir := filepath.Join(pwd, "testdata")
		if err := os.MkdirAll(testdataDir, 0755); err != nil {
			return nil, fmt.Errorf("create testdata directory: %w", err)
		}
		initScriptPath := filepath.Join(testdataDir, "init.sql")
		if err := os.WriteFile(initScriptPath, migrationContent, 0644); err != nil {
			return nil, fmt.Errorf("write PostgreSQL init script: %w", err)
		}
		options = append(options, dockertest.WithMounts([]string{
			fmt.Sprintf("%s:/docker-entrypoint-initdb.d/init.sql", initScriptPath),
		}))
	}

	cleanup, resource, pool, err := dockerrunner.RunDocker("postgres", options...)
	if err != nil {
		return nil, fmt.Errorf("start PostgreSQL test database: %w", err)
	}
	container := &DatabaseContainer{cleanup: cleanup, closeDB: true}
	port := resource.GetPort("5432/tcp")
	if err := pool.Retry(context.Background(), 0, func() error {
		dsn := fmt.Sprintf("host=localhost port=%s user=%s password=%s dbname=%s sslmode=disable",
			port, defaultUser, defaultPassword, defaultDBName)
		db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if err != nil {
			return err
		}
		sqlDB, err := db.DB()
		if err != nil {
			return err
		}
		if err := sqlDB.Ping(); err != nil {
			return err
		}
		container.DB = db
		return nil
	}); err != nil {
		_ = container.Cleanup()
		return nil, fmt.Errorf("connect to PostgreSQL test database: %w", err)
	}
	return container, nil
}
