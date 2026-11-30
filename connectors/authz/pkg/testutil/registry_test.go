package testutil

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var errFakeRun = errors.New("fake run")

// registerFakeTestDatabase registers a test database that records the fixture
// it is asked for and fails, so the tests need no container.
func registerFakeTestDatabase(t *testing.T, cleanup func() error) *[]string {
	t.Helper()
	var fixtures []string
	RegisterTestDatabase("fake", TestDatabase{
		Run: func(fixturePath string) (*DatabaseContainer, error) {
			fixtures = append(fixtures, fixturePath)
			return nil, errFakeRun
		},
		Cleanup: cleanup,
	})
	t.Cleanup(func() {
		testDatabasesMu.Lock()
		delete(testDatabases, "fake")
		testDatabasesMu.Unlock()
	})
	t.Setenv(StorageProviderEnv, "fake")
	return &fixtures
}

func TestRunWithMigrationUsesTheProviderFixture(t *testing.T) {
	fixtures := registerFakeTestDatabase(t, nil)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "init.fake.sql"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := RunWithMigration(filepath.Join(dir, "init.sql"))

	if !errors.Is(err, errFakeRun) {
		t.Fatalf("RunWithMigration error = %v, want the provider's error", err)
	}
	if want := filepath.Join(dir, "init.fake.sql"); len(*fixtures) != 1 || (*fixtures)[0] != want {
		t.Fatalf("provider fixtures = %v, want [%s]", *fixtures, want)
	}
}

func TestRunWithMigrationRequiresTheProviderFixture(t *testing.T) {
	fixtures := registerFakeTestDatabase(t, nil)

	_, err := RunWithMigration(filepath.Join(t.TempDir(), "init.sql"))

	if err == nil || !strings.Contains(err.Error(), "init.fake.sql") {
		t.Fatalf("RunWithMigration without the provider fixture error = %v", err)
	}
	if len(*fixtures) != 0 {
		t.Fatalf("provider was started without its fixture: %v", *fixtures)
	}
}

func TestRunEmptyStartsTheProviderWithoutAFixture(t *testing.T) {
	fixtures := registerFakeTestDatabase(t, nil)

	_, err := RunEmpty()

	if !errors.Is(err, errFakeRun) {
		t.Fatalf("RunEmpty error = %v, want the provider's error", err)
	}
	if len(*fixtures) != 1 || (*fixtures)[0] != "" {
		t.Fatalf("provider fixtures = %q, want one empty fixture", *fixtures)
	}
}

func TestRunEmptyRejectsUnregisteredProvider(t *testing.T) {
	t.Setenv(StorageProviderEnv, "mysql")

	_, err := RunEmpty()

	if err == nil || !strings.Contains(err.Error(), `unsupported Authz test storage provider "mysql"`) {
		t.Fatalf("RunEmpty with an unregistered provider error = %v", err)
	}
}

func TestCleanupTestDatabasesRunsRegisteredCleanups(t *testing.T) {
	cleaned := false
	registerFakeTestDatabase(t, func() error { cleaned = true; return nil })

	if err := CleanupTestDatabases(); err != nil {
		t.Fatal(err)
	}
	if !cleaned {
		t.Fatal("CleanupTestDatabases did not run the registered cleanup")
	}
}
