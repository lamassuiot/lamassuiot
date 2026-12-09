package migrationstest

import (
	"database/sql"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const aesID = "44444444-4444-4444-8444-444444444444"

type symmetricViewRow struct {
	ID            string
	PublicKeyID   sql.NullString
	PublicKey     sql.NullString
	HasPrivateKey bool
	ObjectType    string
	Algorithm     string
	Size          int
}

func selectSymmetricViewRow(t *testing.T, con *gorm.DB, id string) (symmetricViewRow, bool) {
	t.Helper()
	var rows []symmetricViewRow
	require.NoError(t, con.Raw(`SELECT id, public_key_id, public_key, has_private_key, object_type, algorithm, size
		FROM kms.kms_keys_view WHERE id = ?`, id).Scan(&rows).Error)
	if len(rows) == 0 {
		return symmetricViewRow{}, false
	}
	return rows[0], true
}

// Called from TestKMSMigrations: kms_keys_view gets one row per SymmetricKey object (C4 D10), with no public key, and
// keeps the rows of key pairs as they were.
func migrationTest_KMS_20261210100000_symmetric_keys_view(t *testing.T, logger *logrus.Entry, con *gorm.DB) {
	require.NoError(t, con.Exec(`INSERT INTO kms.managed_objects (id, object_type, engine_id, engine_key_id, state,
		cryptographic_algorithm, cryptographic_length, cryptographic_usage_mask, sensitive, extractable, never_extractable,
		always_sensitive) VALUES (?, 'SymmetricKey', 'fs-1', ?, 'PreActive', 'AES', 256, 12, true, false, true, true)`,
		aesID, aesID).Error)
	require.NoError(t, insertObjectRow(t, con, privateID, "PrivateKey", "Active"))
	require.NoError(t, insertObjectRow(t, con, publicID, "PublicKey", "Active"))
	require.NoError(t, con.Exec(`INSERT INTO kms.object_links (object_id, link_type, linked_object_id)
		VALUES (?, 'PublicKeyLink', ?), (?, 'PrivateKeyLink', ?)`, privateID, publicID, publicID, privateID).Error)
	_, found := selectSymmetricViewRow(t, con, aesID)
	require.False(t, found, "before C4 the view has no symmetric keys")

	ApplyMigration(t, logger, con, kmsDBName)

	aes, found := selectSymmetricViewRow(t, con, aesID)
	require.True(t, found)
	assert.False(t, aes.PublicKeyID.Valid, "an AES key has no public object")
	assert.False(t, aes.PublicKey.Valid)
	assert.False(t, aes.HasPrivateKey)
	assert.Equal(t, "SymmetricKey", aes.ObjectType)
	assert.Equal(t, "AES", aes.Algorithm)
	assert.Equal(t, 256, aes.Size)

	pair, found := selectSymmetricViewRow(t, con, privateID)
	require.True(t, found)
	assert.Equal(t, publicID, pair.PublicKeyID.String, "a pair keeps its public object id")
	assert.True(t, pair.HasPrivateKey)

	RollbackMigration(t, logger, con, kmsDBName, "20261210100000_symmetric_keys_view")
	_, found = selectSymmetricViewRow(t, con, aesID)
	assert.False(t, found, "down restores the C2 view")
	ApplyMigration(t, logger, con, kmsDBName)

	require.NoError(t, con.Exec(`DELETE FROM kms.object_links WHERE object_id IN (?, ?)`, privateID, publicID).Error)
	require.NoError(t, con.Exec(`DELETE FROM kms.managed_objects WHERE id IN (?, ?, ?)`, aesID, privateID, publicID).Error)
}
