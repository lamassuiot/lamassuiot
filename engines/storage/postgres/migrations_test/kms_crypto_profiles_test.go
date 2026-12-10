package migrationstest

import (
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// Crypto profiles and the policy state live in the kms schema; profile names are unique and the state is a singleton.
func migrationTest_KMS_20261211100000_crypto_profiles(t *testing.T, logger *logrus.Entry, con *gorm.DB) {
	ApplyMigration(t, logger, con, kmsDBName)

	insert := func(id, name string) error {
		return con.Exec(`INSERT INTO kms.crypto_profiles (id, name, allowed_algorithms, created_at, updated_at)
			VALUES (?, ?, '[{"algorithm":"ECDSA","min_size":384}]', now(), now())`, id, name).Error
	}
	require.NoError(t, insert("cp-1", "iot"))
	assert.ErrorContains(t, insert("cp-2", "iot"), "crypto_profiles_name_key")

	var desc string
	require.NoError(t, con.Raw(`SELECT description FROM kms.crypto_profiles WHERE id = 'cp-1'`).Scan(&desc).Error)
	assert.Equal(t, "", desc)

	require.NoError(t, con.Exec(`INSERT INTO kms.crypto_policy_state (policy_hash, baseline, applied_at) VALUES ('h', 'v4', now())`).Error)
	assert.Error(t, con.Exec(`INSERT INTO kms.crypto_policy_state (id, policy_hash, baseline, applied_at) VALUES (2, 'h', 'v4', now())`).Error)

	require.NoError(t, con.Exec(`DELETE FROM kms.crypto_profiles WHERE id = 'cp-1'`).Error)
	require.NoError(t, con.Exec(`DELETE FROM kms.crypto_policy_state`).Error)
}
