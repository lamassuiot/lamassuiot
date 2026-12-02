package postgres

import (
	"fmt"

	"gorm.io/gorm"
)

// The C2 guards (KMIP managed objects) read the system catalogs only, which every database user can read: a service
// connecting with a user other than the one that ran the migrations needs no extra grant for them.

// tableExists tells whether schema.table exists.
func tableExists(db *gorm.DB, schema, table string) (bool, error) {
	var exists bool
	err := db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_class t JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE n.nspname = ? AND t.relname = ? AND t.relkind IN ('r', 'p'))`, schema, table).Scan(&exists).Error
	if err != nil {
		return false, fmt.Errorf("look for %s.%s: %w", schema, table, err)
	}
	return exists, nil
}

// referencesManagedObjects tells whether schema.table has a foreign key into kms.managed_objects, which the ca and va
// C2 migrations add to ca.certificates and va.crl_settings.
func referencesManagedObjects(db *gorm.DB, schema, table string) (bool, error) {
	var exists bool
	err := db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_constraint c
		JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace tn ON tn.oid = t.relnamespace
		JOIN pg_class r ON r.oid = c.confrelid JOIN pg_namespace rn ON rn.oid = r.relnamespace
		WHERE c.contype = 'f' AND tn.nspname = ? AND t.relname = ? AND rn.nspname = 'kms' AND r.relname = 'managed_objects')`,
		schema, table).Scan(&exists).Error
	if err != nil {
		return false, fmt.Errorf("read the foreign keys of %s.%s: %w", schema, table, err)
	}
	return exists, nil
}

// requireManagedObjectReferences refuses a schema whose table does not reference kms.managed_objects yet: the
// repositories of the CA and the VA read and write those references.
func requireManagedObjectReferences(db *gorm.DB, schema, table, migration string) error {
	ok, err := referencesManagedObjects(db, schema, table)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s.%s does not reference kms.managed_objects: the %s migration (KMIP managed objects) is not applied. Migrate the %s schema before starting the service",
			schema, table, migration, schema)
	}
	return nil
}

// requireKMSReferencesConverted refuses to serve the KMS while another schema still references kms.kms_keys, or holds
// certificates or CRL settings that do not reference the managed objects yet: the KMS writes the managed objects only,
// and keys it deleted or imported meanwhile would be missed by the ca and va migrations still to run.
func requireKMSReferencesConverted(db *gorm.DB) error {
	var constraints *string
	if err := db.Raw(`SELECT string_agg(format('%s.%s', c.conrelid::regclass, c.conname), ', ' ORDER BY 1)
		FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE c.contype = 'f' AND c.confrelid = to_regclass('kms.kms_keys') AND n.nspname <> 'kms'`).
		Scan(&constraints).Error; err != nil {
		return fmt.Errorf("read the references to kms.kms_keys: %w", err)
	}
	if constraints != nil && *constraints != "" {
		return fmt.Errorf("the ca and va C2 migrations are not applied: %s still reference kms.kms_keys. Migrate the ca and va schemas before starting the KMS",
			*constraints)
	}

	for _, ref := range []struct{ schema, table, migration string }{
		{CA_SCHEMA, "certificates", "ca/20261201110000_certificate_key_object"},
		{VA_SCHEMA, "crl_settings", "va/20261201120000_crl_settings_signer_object"},
	} {
		exists, err := tableExists(db, ref.schema, ref.table)
		if err != nil {
			return err
		}
		if !exists {
			continue // a KMS-only database, a fresh install, or a schema of 3.8 without that table yet
		}
		ok, err := referencesManagedObjects(db, ref.schema, ref.table)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s.%s does not reference kms.managed_objects: the %s migration is not applied. Migrate the %s schema before starting the KMS",
				ref.schema, ref.table, ref.migration, ref.schema)
		}
	}
	return nil
}
