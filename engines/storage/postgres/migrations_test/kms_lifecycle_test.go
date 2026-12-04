package migrationstest

import (
	"context"
	"database/sql"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const lifecycleVersion = int64(20261208100000)

const (
	privateID = "11111111-1111-4111-8111-111111111111"
	publicID  = "22222222-2222-4222-8222-222222222222"
	otherID   = "33333333-3333-4333-8333-333333333333"
)

func insertObjectRow(t *testing.T, con *gorm.DB, id, objectType, state string) error {
	t.Helper()
	return con.Exec(`INSERT INTO kms.managed_objects (id, object_type, state, cryptographic_algorithm, cryptographic_length,
		cryptographic_usage_mask, sensitive, extractable, never_extractable, always_sensitive)
		VALUES (?, ?, ?, 'ECDSA', 256, 0, false, false, false, false)`, id, objectType, state).Error
}

func keyInUse(t *testing.T, con *gorm.DB, ids ...string) sql.NullString {
	t.Helper()
	var holder sql.NullString
	require.NoError(t, con.Raw(`SELECT kms.key_in_use(?::text[])`, "{"+join(ids)+"}").Scan(&holder).Error)
	return holder
}

func join(ids []string) string {
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ","
		}
		out += id
	}
	return out
}

// Called from TestKMSMigrations: the state column only takes the KMIP state names, and the CA guard answers NULL while
// the ca and va schemas do not exist.
func migrationTest_KMS_20261208100000_lifecycle(t *testing.T, logger *logrus.Entry, con *gorm.DB) {
	ApplyMigration(t, logger, con, kmsDBName)

	require.NoError(t, insertObjectRow(t, con, privateID, "PrivateKey", "PreActive"))
	assert.ErrorContains(t, insertObjectRow(t, con, otherID, "PrivateKey", "Pre-Active"), "managed_objects_state")
	for _, s := range []string{"Active", "Deactivated", "Compromised", "Destroyed", "DestroyedCompromised"} {
		require.NoError(t, con.Exec(`UPDATE kms.managed_objects SET state = ? WHERE id = ?`, s, privateID).Error, s)
	}
	assert.False(t, keyInUse(t, con, privateID).Valid, "no ca or va schema: nothing holds the key")
	require.NoError(t, con.Exec(`DELETE FROM kms.managed_objects WHERE id = ?`, privateID).Error)
}

// The CA guard (C3 D2, D5): a CA certificate that is neither REVOKED nor EXPIRED, or ACTIVE CRL settings, hold the key,
// whichever object of the pair they point at.
func TestKeyInUse(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()
	_, err := postgres.NewMigrator(logger, con).Goose.UpTo(context.Background(), lifecycleVersion)
	require.NoError(t, err)

	require.NoError(t, con.Exec(`CREATE SCHEMA ca`).Error)
	require.NoError(t, con.Exec(`CREATE TABLE ca.certificates (serial_number text, key_id text, is_ca boolean, status text)`).Error)
	assert.False(t, keyInUse(t, con, privateID, publicID).Valid, "va not migrated yet: only certificates are read")

	require.NoError(t, con.Exec(`INSERT INTO ca.certificates VALUES ('aa', ?, true, 'ACTIVE')`, publicID).Error)
	assert.Equal(t, "certificate aa", keyInUse(t, con, privateID, publicID).String)
	assert.False(t, keyInUse(t, con, otherID).Valid)

	for _, status := range []string{"REVOKED", "EXPIRED"} {
		require.NoError(t, con.Exec(`UPDATE ca.certificates SET status = ?`, status).Error)
		assert.False(t, keyInUse(t, con, privateID, publicID).Valid, status)
	}
	// ca.certificates.status is nullable: a CA certificate without a status is not known to be retired, so it holds.
	require.NoError(t, con.Exec(`UPDATE ca.certificates SET status = NULL`).Error)
	assert.Equal(t, "certificate aa", keyInUse(t, con, privateID, publicID).String, "NULL status")
	require.NoError(t, con.Exec(`UPDATE ca.certificates SET status = 'ACTIVE', is_ca = false`).Error)
	assert.False(t, keyInUse(t, con, publicID).Valid, "a leaf certificate does not hold its key")

	require.NoError(t, con.Exec(`CREATE SCHEMA va`).Error)
	require.NoError(t, con.Exec(`CREATE TABLE va.crl_settings (ca_id text, signer_key_id text, status text)`).Error)
	require.NoError(t, con.Exec(`INSERT INTO va.crl_settings VALUES ('ca-1', ?, 'ACTIVE')`, privateID).Error)
	assert.Equal(t, "CRL settings of CA ca-1", keyInUse(t, con, privateID, publicID).String)
	require.NoError(t, con.Exec(`UPDATE va.crl_settings SET status = 'FINAL'`).Error)
	assert.False(t, keyInUse(t, con, privateID, publicID).Valid)

	// The function runs with search_path kms, pg_temp: a table of the caller's schema cannot stand in for ca.certificates.
	require.NoError(t, con.Exec(`CREATE TABLE kms.certificates (serial_number text, key_id text, is_ca boolean, status text)`).Error)
	require.NoError(t, con.Exec(`INSERT INTO kms.certificates VALUES ('zz', ?, true, 'ACTIVE')`, privateID).Error)
	assert.False(t, keyInUse(t, con, privateID).Valid)
}
