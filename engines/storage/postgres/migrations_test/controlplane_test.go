package migrationstest

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/assert"

	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

var controlPlaneDBName = "controlplane"

func migrationTest_ControlPlane_20261023120000_create_controlplane(t *testing.T, logger *logrus.Entry, con *gorm.DB) {
	ApplyMigration(t, logger, con, controlPlaneDBName)

	var organizationName string
	tx := con.Raw("SELECT name FROM organizations WHERE id = ?", models.DefaultOrganizationID).Scan(&organizationName)
	if tx.Error != nil {
		t.Fatalf("failed to read the default organization: %v", tx.Error)
	}
	assert.Equal(t, "Default Organization", organizationName)

	var instanceName string
	tx = con.Raw("SELECT name FROM instances WHERE id = ?", models.DefaultInstanceID).Scan(&instanceName)
	if tx.Error != nil {
		t.Fatalf("failed to read the default instance: %v", tx.Error)
	}
	assert.Equal(t, "Default Instance", instanceName)

	var organizationID, instanceID, status, isolationMode string
	err := con.Raw("SELECT organization_id, instance_id, status, isolation_mode FROM tenants WHERE id = ?", models.DefaultTenantID).
		Row().Scan(&organizationID, &instanceID, &status, &isolationMode)
	if err != nil {
		t.Fatalf("failed to read the default tenant: %v", err)
	}
	assert.Equal(t, models.DefaultOrganizationID, organizationID)
	assert.Equal(t, models.DefaultInstanceID, instanceID)
	assert.Equal(t, "ACTIVE", status)
	assert.Equal(t, "POOLED", isolationMode)

	tx = con.Exec(`INSERT INTO organizations (id, name) VALUES ('org-b', 'Org B')`)
	if tx.Error != nil {
		t.Fatalf("failed to insert an organization: %v", tx.Error)
	}
	tx = con.Exec(`INSERT INTO tenants (id, organization_id, instance_id, name, status, isolation_mode)
		VALUES ('tenant-b', 'org-b', '00000000-0000-0000-0000-000000000003', 'Tenant B', 'ACTIVE', 'POOLED')`)
	if tx.Error != nil {
		t.Fatalf("failed to insert a tenant: %v", tx.Error)
	}

	for _, table := range []string{"identities", "memberships"} {
		var exists bool
		if err := con.Raw("SELECT to_regclass(?) IS NOT NULL", table).Scan(&exists).Error; err != nil {
			t.Fatalf("failed to check table %s: %v", table, err)
		}
		assert.False(t, exists, "the control plane must not have the %s table: memberships belong to Authz", table)
	}

	tx = con.Exec(`INSERT INTO tenants (id, organization_id, instance_id, name, status, isolation_mode)
		VALUES ('tenant-provisioning', 'org-b', '00000000-0000-0000-0000-000000000003', 'Provisioning', 'PROVISIONING', 'POOLED')`)
	assert.Error(t, tx.Error, "PROVISIONING is not a tenant status")

	tx = con.Exec(`INSERT INTO tenants (id, organization_id, instance_id, name, status, isolation_mode)
		VALUES ('tenant-unknown-instance', 'org-b', 'unknown-instance', 'Unknown Instance', 'ACTIVE', 'POOLED')`)
	assert.Error(t, tx.Error, "the instance must exist")
}

func TestControlPlaneMigrations(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "test")
	cleanup, con := RunDB(t, logger, controlPlaneDBName)

	defer cleanup()

	migrationTest_ControlPlane_20261023120000_create_controlplane(t, logger, con)
	if t.Failed() {
		t.Fatalf("failed while running migration v20261023120000_create_controlplane")
	}
}
