package postgrestest

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	postgres "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/require"
)

// The versions the C2 guards require: the ca and va migrations that move the key references onto the managed objects.
const (
	caVersionOf38             = int64(20260520120000) // the ca schema Lamassu 3.8 leaves: no key references yet
	caCertificatesViewVersion = int64(20261104130000) // last ca migration before C2
	vaCRLSettingsVersion      = int64(20261111120000) // last va migration before C2
)

// The KMS serves keys from the managed objects; a foreign key of another schema into kms.kms_keys means the ca or va
// C2 migration has not run, and those references would point at rows the KMS no longer writes.
func TestKMSRepositoryRefusesUnconvertedReferences(t *testing.T) {
	cfg, suite := BeforeSuite([]string{postgres.KMS_SCHEMA, postgres.CA_SCHEMA}, false)
	defer suite.AfterSuite()
	logger := helpers.SetupLogger(config.Info, "PostgreSQL", "Test")
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.KMS_SCHEMA))
	require.NoError(t, suite.DB[postgres.CA_SCHEMA].Exec(`CREATE TABLE ca.old_refs (engine_id text, key_id text,
		CONSTRAINT old_refs_key_fk FOREIGN KEY (engine_id, key_id) REFERENCES kms.kms_keys (engine_id, key_id))`).Error)

	engine, err := postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetKMSStorage()
	require.ErrorContains(t, err, "old_refs_key_fk")
	require.ErrorContains(t, err, "the ca and va C2 migrations are not applied")

	require.NoError(t, suite.DB[postgres.CA_SCHEMA].Exec(`DROP TABLE ca.old_refs`).Error)
	engine, err = postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetKMSStorage()
	require.NoError(t, err, "no ca certificates yet (a KMS-only database or a fresh install): the KMS starts")
}

// On a 3.8 upgrade the ca certificates exist before any reference to the KMS: the KMS waits for the ca C2 migration,
// or keys could be deleted or imported where the next ca migrations do not look.
func TestKMSRepositoryRefusesUnmigratedCertificates(t *testing.T) {
	cfg, suite := BeforeSuite([]string{postgres.KMS_SCHEMA, postgres.CA_SCHEMA}, false)
	defer suite.AfterSuite()
	logger := helpers.SetupLogger(config.Info, "PostgreSQL", "Test")
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.KMS_SCHEMA))
	_, err := postgres.NewMigrator(logger, suite.DB[postgres.CA_SCHEMA]).Goose.UpTo(context.Background(), caVersionOf38)
	require.NoError(t, err)

	engine, err := postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetKMSStorage()
	require.ErrorContains(t, err, "ca.certificates does not reference kms.managed_objects")

	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.CA_SCHEMA))
	engine, err = postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetKMSStorage()
	require.NoError(t, err)
}

func TestCARepositoryRefusesOldSchema(t *testing.T) {
	cfg, suite := BeforeSuite([]string{postgres.KMS_SCHEMA, postgres.CA_SCHEMA}, false)
	defer suite.AfterSuite()
	logger := helpers.SetupLogger(config.Info, "PostgreSQL", "Test")
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.KMS_SCHEMA))
	_, err := postgres.NewMigrator(logger, suite.DB[postgres.CA_SCHEMA]).Goose.UpTo(context.Background(), caCertificatesViewVersion)
	require.NoError(t, err)

	engine, err := postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetCAStorage()
	require.ErrorContains(t, err, "ca.certificates does not reference kms.managed_objects")
	_, err = engine.GetCertStorage()
	require.ErrorContains(t, err, "ca/20261201110000")

	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.CA_SCHEMA))
	engine, err = postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetCAStorage()
	require.NoError(t, err)
}

func TestVARepositoryRefusesOldSchema(t *testing.T) {
	cfg, suite := BeforeSuite([]string{postgres.KMS_SCHEMA, postgres.CA_SCHEMA, postgres.VA_SCHEMA}, false)
	defer suite.AfterSuite()
	logger := helpers.SetupLogger(config.Info, "PostgreSQL", "Test")
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.KMS_SCHEMA))
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.CA_SCHEMA))
	_, err := postgres.NewMigrator(logger, suite.DB[postgres.VA_SCHEMA]).Goose.UpTo(context.Background(), vaCRLSettingsVersion)
	require.NoError(t, err)

	engine, err := postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetCRLSettingsStorage()
	require.ErrorContains(t, err, "va.crl_settings does not reference kms.managed_objects")

	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.VA_SCHEMA))
	engine, err = postgres.NewStorageEngine(logger, cfg)
	require.NoError(t, err)
	_, err = engine.GetCRLSettingsStorage()
	require.NoError(t, err)
}
