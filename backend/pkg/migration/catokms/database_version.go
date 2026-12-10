// SPDX-License-Identifier: AGPL-3.0-only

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

// caKeyReferencesVersion is the ca migration that makes every certificate reference its key in the KMS. It stops while
// the key of a CA is missing, so once it is applied the keys of the CAs are in the KMS.
const caKeyReferencesVersion = int64(20261030120000)

// kmsKeyIdentityVersion is the kms migration that adds the id and the digest of a key (kms_keys.digest), which the KMS
// repository reads and writes.
const kmsKeyIdentityVersion = int64(20261124100000)

// noSchemaVersion is the version of a schema that has no goose version table.
const noSchemaVersion = int64(-1)

// checkDatabaseVersion decides, from the versions of the kms and ca schemas, whether the tool runs. It upgrades a Lamassu
// 3.8 database only: the ca schema is at its 3.8 version, or past it but short of the key references, where a ca
// migration run before this tool stops; the kms schema is at its 3.8 version or later. Once the ca schema has the key
// references, the keys of its CAs are in the KMS and the tool does nothing: a Helm hook runs it on every later upgrade
// too. Any other database is refused.
func checkDatabaseVersion(kms, ca int64) (run bool, err error) {
	switch {
	case ca >= caKeyReferencesVersion && kms > kmsVersionOf38:
		return false, nil
	case ca >= caVersionOf38 && ca < caKeyReferencesVersion && kms >= kmsVersionOf38:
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
