package edition

import (
	"errors"
	"testing"
)

func TestEnterpriseOnlyErrorExplainsEnterpriseProviders(t *testing.T) {
	err := EnterpriseOnlyError("storage", " Oracle ")

	if !errors.Is(err, ErrEnterpriseOnly) {
		t.Fatalf("EnterpriseOnlyError(oracle) = %v, want ErrEnterpriseOnly", err)
	}
	want := `storage provider "oracle" is only available in Lamassu Enterprise builds (build with -tags enterprise)`
	if err.Error() != want {
		t.Fatalf("EnterpriseOnlyError(oracle) = %q, want %q", err, want)
	}
}

func TestEnterpriseOnlyErrorIgnoresOtherProviders(t *testing.T) {
	for _, provider := range []string{"postgres", "mysql", ""} {
		if err := EnterpriseOnlyError("storage", provider); err != nil {
			t.Errorf("EnterpriseOnlyError(%q) = %v, want nil", provider, err)
		}
	}
}
