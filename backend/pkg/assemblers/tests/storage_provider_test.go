package tests

import (
	"strings"
	"testing"
)

func TestPrepareStorageForTestRejectsUnregisteredProvider(t *testing.T) {
	_, err := PrepareStorageForTest("never-registered", nil)

	if err == nil || !strings.Contains(err.Error(), `test storage provider "never-registered" is not registered`) {
		t.Fatalf("PrepareStorageForTest with an unregistered provider error = %v", err)
	}
}
