package catokms

import (
	"context"
	"fmt"
	"strconv"

	"gorm.io/gorm"
)

// The versions of the kms and ca schemas that Lamassu 3.8 leaves; 3.8.0 and 3.8.1 leave the same ones. The ca version
// tells 3.8 from 3.7, whose kms schema is the one of 3.8.
const (
	kmsVersionOf38 = int64(20251031174938)
	caVersionOf38  = int64(20260520120000)
)

// noSchemaVersion is the version of a schema that has no goose version table.
const noSchemaVersion = int64(-1)

// checkDatabaseVersion decides, from the versions of the kms and ca schemas, whether the tool runs. It upgrades a Lamassu
// 3.8 database only: the ca schema is at its 3.8 version, and the kms schema at its 3.8 version or later, as an upgrade
// interrupted after this tool and the kms migration leaves it. Once the ca schema is migrated, the keys of its CAs are
// in the KMS and the tool does nothing: a Helm hook runs it on every later upgrade too. Any other database is refused.
func checkDatabaseVersion(kms, ca int64) (run bool, err error) {
	switch {
	case ca > caVersionOf38 && kms > kmsVersionOf38:
		return false, nil
	case ca == caVersionOf38 && kms >= kmsVersionOf38:
		return true, nil
	}
	return false, fmt.Errorf("the database is not a Lamassu 3.8 one: its ca schema is at version %s and its kms schema at %s, "+
		"where 3.8 has ca at %d and kms at %d. Upgrade it to Lamassu 3.8 before upgrading to 4.0",
		versionText(ca), versionText(kms), caVersionOf38, kmsVersionOf38)
}

func versionText(v int64) string {
	if v == noSchemaVersion {
		return "none (no goose_db_version table)"
	}
	return strconv.FormatInt(v, 10)
}

// schemaVersion reads the version of the schema of a connection from its goose table, without creating the table as the
// goose provider does.
func schemaVersion(ctx context.Context, db *gorm.DB) (int64, error) {
	var exists bool
	if err := db.WithContext(ctx).Raw(`SELECT to_regclass('goose_db_version') IS NOT NULL`).Scan(&exists).Error; err != nil {
		return 0, fmt.Errorf("read the goose version table: %w", err)
	}
	if !exists {
		return noSchemaVersion, nil
	}
	var version int64
	if err := db.WithContext(ctx).Raw(`SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).
		Scan(&version).Error; err != nil {
		return 0, fmt.Errorf("read the goose version table: %w", err)
	}
	return version, nil
}
