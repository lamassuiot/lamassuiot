package migrationstest

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	postgres_test "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	postgresDriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
)

const (
	dmsBeforeCryptoProfileVersion = int64(20261022120000)
	dmsCryptoProfileVersion       = int64(20261211120000)
)

func newKMSAndDMSWorld(t *testing.T) (map[string]*gorm.DB, func(schema string, version int64) error, func() error) {
	t.Helper()
	logger := chelpers.SetupLogger(config.Info, "test", "dms-crypto")
	cleanup, cfg, err := postgres_test.RunPostgresDocker(map[string]string{"kms": "", "dmsmanager": ""}, false)
	require.NoError(t, err)
	db := map[string]*gorm.DB{}
	for _, schema := range []string{"kms", "dmsmanager"} {
		dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=pki port=%d search_path=%s sslmode=disable",
			cfg.Hostname, cfg.Username, cfg.Password, cfg.Port, schema)
		con, err := gorm.Open(postgresDriver.New(postgresDriver.Config{DSN: dsn, PreferSimpleProtocol: true}),
			&gorm.Config{Logger: postgres.NewGormLogger(logger)})
		require.NoError(t, err)
		require.NoError(t, con.Exec("CREATE SCHEMA IF NOT EXISTS "+schema).Error)
		db[schema] = con
	}
	upTo := func(schema string, version int64) error {
		_, err := postgres.NewMigrator(logger, db[schema]).Goose.UpTo(context.Background(), version)
		return err
	}
	return db, upTo, cleanup
}

func insertDMS(t *testing.T, db *gorm.DB, id, name string, issuanceProfile map[string]any) {
	t.Helper()
	settings, err := json.Marshal(map[string]any{"issuance_profile": issuanceProfile, "issuance_profile_id": ""})
	require.NoError(t, err)
	require.NoError(t, db.Exec(`INSERT INTO dms (id, name, metadata, creation_date, settings) VALUES (?, ?, '{}', now(), ?)`,
		id, name, string(settings)).Error)
}

func dmsIssuanceProfile(t *testing.T, db *gorm.DB, id string) map[string]any {
	t.Helper()
	var raw string
	require.NoError(t, db.Raw(`SELECT settings::text FROM dms WHERE id = ?`, id).Scan(&raw).Error)
	var settings map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &settings))
	ip, _ := settings["issuance_profile"].(map[string]any)
	return ip
}

func TestDMSCryptoProfileMigration(t *testing.T) {
	db, upTo, cleanup := newKMSAndDMSWorld(t)
	defer func() { _ = cleanup() }()
	require.NoError(t, upTo("kms", kmsCryptoProfilesVersion))
	require.NoError(t, upTo("dmsmanager", dmsBeforeCryptoProfileVersion))

	insertDMS(t, db["dmsmanager"], "aaaaaaaa-1", "line-1", map[string]any{"name": "inline", "crypto_enforcement": map[string]any{
		"enabled": true, "allow_rsa_keys": false, "allowed_rsa_key_sizes": nil, "allow_ecdsa_keys": true, "allowed_ecdsa_key_sizes": []int{384}}})
	insertDMS(t, db["dmsmanager"], "bbbbbbbb-2", "line-1", map[string]any{"name": "inline", "crypto_enforcement": map[string]any{
		"enabled": true, "allow_rsa_keys": true, "allowed_rsa_key_sizes": []int{}, "allow_ecdsa_keys": true, "allowed_ecdsa_key_sizes": nil}})
	insertDMS(t, db["dmsmanager"], "cccccccc-3", "off", map[string]any{"name": "inline", "crypto_enforcement": map[string]any{
		"enabled": false, "allow_rsa_keys": true}})
	insertDMS(t, db["dmsmanager"], "dddddddd-4", "no-inline", nil)

	require.NoError(t, upTo("dmsmanager", dmsCryptoProfileVersion))

	profileOf := func(dmsID string) (string, []map[string]any) {
		ip := dmsIssuanceProfile(t, db["dmsmanager"], dmsID)
		require.NotNil(t, ip)
		assert.NotContains(t, ip, "crypto_enforcement", "the legacy block is removed")
		id, _ := ip["crypto_profile_id"].(string)
		if id == "" {
			return "", nil
		}
		var row struct {
			Name  string
			Rules string
		}
		require.NoError(t, db["kms"].Raw(`SELECT name, allowed_algorithms::text AS rules FROM kms.crypto_profiles WHERE id = ?`, id).Scan(&row).Error)
		var rules []map[string]any
		require.NoError(t, json.Unmarshal([]byte(row.Rules), &rules))
		return row.Name, rules
	}

	name1, rules1 := profileOf("aaaaaaaa-1")
	assert.Equal(t, []map[string]any{{"algorithm": "ECDSA", "sizes": []any{384.0}}}, rules1)
	name2, rules2 := profileOf("bbbbbbbb-2")
	assert.Equal(t, []map[string]any{{"algorithm": "ECDSA"}}, rules2, "[] allows no RSA size; null any ECDSA")
	assert.ElementsMatch(t, []string{"line-1 issuance profile (migrated)", "line-1 issuance profile (migrated bbbbbbbb)"}, []string{name1, name2})

	name3, _ := profileOf("cccccccc-3")
	assert.Empty(t, name3, "enforcement off: no profile")
	assert.Nil(t, dmsIssuanceProfile(t, db["dmsmanager"], "dddddddd-4"))
}

func TestDMSCryptoProfileMigrationNeedsKMS(t *testing.T) {
	_, upTo, cleanup := newKMSAndDMSWorld(t)
	defer func() { _ = cleanup() }()
	require.NoError(t, upTo("kms", int64(20261210100000)))
	require.NoError(t, upTo("dmsmanager", dmsBeforeCryptoProfileVersion))
	err := upTo("dmsmanager", dmsCryptoProfileVersion)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "migrate the kms schema before")
}

// DMS ids are chosen by the user: three DMSs with the same name whose ids share their first 8 characters must still get
// distinct profile names instead of aborting the migration.
func TestDMSCryptoProfileMigrationNamesNeverCollide(t *testing.T) {
	db, upTo, cleanup := newKMSAndDMSWorld(t)
	defer func() { _ = cleanup() }()
	require.NoError(t, upTo("kms", kmsCryptoProfilesVersion))
	require.NoError(t, upTo("dmsmanager", dmsBeforeCryptoProfileVersion))
	block := map[string]any{"name": "inline", "crypto_enforcement": map[string]any{"enabled": true, "allow_ecdsa_keys": true}}
	for _, id := range []string{"factory-a", "factory-b", "factory-c"} {
		insertDMS(t, db["dmsmanager"], id, "line", block)
	}
	require.NoError(t, upTo("dmsmanager", dmsCryptoProfileVersion))

	var names []string
	require.NoError(t, db["kms"].Raw(`SELECT name FROM kms.crypto_profiles ORDER BY name`).Scan(&names).Error)
	require.Len(t, names, 3)
	assert.Equal(t, 3, len(map[string]bool{names[0]: true, names[1]: true, names[2]: true}))
}
