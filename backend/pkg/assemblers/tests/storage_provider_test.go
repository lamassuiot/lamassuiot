package tests

import (
	"errors"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/edition"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/subsystems"
)

func TestPrepareStorageForTestRejectsUnregisteredProvider(t *testing.T) {
	_, err := PrepareStorageForTest("never-registered", nil)

	if err == nil || !strings.Contains(err.Error(), `test storage provider "never-registered" is not registered`) {
		t.Fatalf("PrepareStorageForTest with an unregistered provider error = %v", err)
	}
}

func TestPrepareStorageForTestExplainsMissingEnterpriseProvider(t *testing.T) {
	if _, ok := subsystems.LookupSubsystemBuilder[subsystems.StorageSubsystem](subsystems.Oracle); ok {
		t.Skip("this build includes the Oracle storage subsystem")
	}

	_, err := PrepareStorageForTest("oracle", nil)

	if !errors.Is(err, edition.ErrEnterpriseOnly) {
		t.Fatalf("PrepareStorageForTest(oracle) error = %v, want ErrEnterpriseOnly", err)
	}
}
