// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package oracle

import (
	"strings"
	"testing"
)

func TestOracleMigratorRejectsASchema(t *testing.T) {
	_, err := oracleProvider{}.NewMigrator(nil, "authz")
	if err == nil || !strings.Contains(err.Error(), "schema must be empty") {
		t.Fatalf("Oracle migrator with a schema error = %v", err)
	}
}
