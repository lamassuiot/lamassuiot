package testutil

import "gorm.io/gorm"

func CreateControlPlaneTenants(db *gorm.DB, tenants map[string]string) error {
	for _, stmt := range []string{
		`CREATE SCHEMA controlplane`,
		`CREATE TABLE controlplane.tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL)`,
	} {
		if err := db.Exec(stmt).Error; err != nil {
			return err
		}
	}
	for id, status := range tenants {
		if err := db.Exec(`INSERT INTO controlplane.tenants VALUES (?, ?, ?)`, id, "Tenant "+id, status).Error; err != nil {
			return err
		}
	}
	return nil
}
