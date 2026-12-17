package migrationstest

import (
	"bytes"
	"context"
	"log"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/require"
)

func TestDecommissionedDeviceCertificatesKeepTheirHold(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "device migration")
	cleanup, db := RunDB(t, logger, postgres.DEVICE_SCHEMA)
	defer cleanup()
	m := postgres.NewMigrator(logger, db).Goose
	ctx := context.Background()
	const version = int64(20261216120000)
	_, err := m.UpTo(ctx, version-1)
	require.NoError(t, err)

	require.NoError(t, db.Exec(`CREATE SCHEMA ca;
		CREATE TABLE ca.certificates (
			serial_number text PRIMARY KEY, status text, revocation_reason text,
			revocation_timestamp timestamptz, metadata jsonb,
			subject_common_name text DEFAULT 'retired', is_ca boolean DEFAULT false
		)`).Error)
	require.NoError(t, db.Exec(`INSERT INTO devices (id, tenant_id, status, identity_slot) VALUES
		('retired', '00000000-0000-0000-0000-000000000002', 'DECOMMISSIONED', '{"versions":{"0":"held-0","1":"held-1","2":"permanent","3":"active-cert","4":"no-marker","5":"deleted-cert"}}'),
		('also-retired', '00000000-0000-0000-0000-000000000002', 'DECOMMISSIONED', '{"versions":{"0":"missing-cert"}}'),
		('active', '00000000-0000-0000-0000-000000000002', 'ACTIVE', '{"versions":{"0":"active-device","1":"missing-active"}}'),
		('no-slot', '00000000-0000-0000-0000-000000000002', 'DECOMMISSIONED', NULL),
		('invalid-versions', '00000000-0000-0000-0000-000000000002', 'DECOMMISSIONED', '{"versions":null}')`).Error)
	require.NoError(t, db.Exec(`INSERT INTO ca.certificates (serial_number, status, revocation_reason, revocation_timestamp, metadata) VALUES
		('held-0','REVOKED','CertificateHold','2026-01-01', '{"lamassu.io/ca/suspended-by-cascade":"ca-1","keep":"yes"}'),
		('held-1','REVOKED','CertificateHold','2026-01-02', '{"lamassu.io/ca/suspended-by-cascade":"ca-1","keep":"yes"}'),
		('permanent','REVOKED','CessationOfOperation','2026-01-03', '{"lamassu.io/ca/suspended-by-cascade":"ca-1"}'),
		('active-cert','ACTIVE','Unspecified','2026-01-04', '{"lamassu.io/ca/suspended-by-cascade":"ca-1"}'),
		('no-marker','REVOKED','CertificateHold','2026-01-05', '{"keep":"yes"}'),
		('active-device','REVOKED','CertificateHold','2026-01-06', '{"lamassu.io/ca/suspended-by-cascade":"ca-1"}'),
		('unlinked','REVOKED','CertificateHold','2026-01-07', '{"lamassu.io/ca/suspended-by-cascade":"ca-1"}')`).Error)
	// Legacy bound certificates can have a different CN; explicit attachment metadata identifies the target.
	require.NoError(t, db.Exec(`UPDATE ca.certificates SET subject_common_name = 'other-cn',
		metadata = metadata || '{"lamassu.io/ra/attached-to":{"device_id":"retired"}}'::jsonb WHERE serial_number = 'held-1'`).Error)
	require.NoError(t, db.Exec(`CREATE TABLE before_certificates AS SELECT * FROM ca.certificates`).Error)

	var warnings bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&warnings)
	defer log.SetOutput(previous)
	_, err = m.ApplyVersion(ctx, version, true)
	require.NoError(t, err)
	require.Contains(t, warnings.String(), `certificate "deleted-cert" for decommissioned device "retired"`)
	require.Contains(t, warnings.String(), `certificate "missing-cert" for decommissioned device "also-retired"`)
	require.NotContains(t, warnings.String(), "missing-active")
	require.NotContains(t, warnings.String(), "held-0")

	for _, serial := range []string{"held-0", "held-1"} {
		var removed bool
		require.NoError(t, db.Raw(`SELECT c.metadata = b.metadata - 'lamassu.io/ca/suspended-by-cascade'
			FROM ca.certificates c JOIN before_certificates b USING (serial_number) WHERE c.serial_number = ?`, serial).Scan(&removed).Error)
		require.True(t, removed, "only the cascade marker is removed for %s", serial)
	}
	var changedOtherFields int64
	require.NoError(t, db.Raw(`SELECT count(*) FROM ca.certificates c JOIN before_certificates b USING (serial_number)
		WHERE (to_jsonb(c) - 'metadata') IS DISTINCT FROM (to_jsonb(b) - 'metadata')`).Scan(&changedOtherFields).Error)
	require.Zero(t, changedOtherFields)
	var changedOtherMetadata int64
	require.NoError(t, db.Raw(`SELECT count(*) FROM ca.certificates c JOIN before_certificates b USING (serial_number)
		WHERE c.serial_number NOT IN ('held-0', 'held-1') AND c.metadata IS DISTINCT FROM b.metadata`).Scan(&changedOtherMetadata).Error)
	require.Zero(t, changedOtherMetadata)
}

func TestDecommissionedCertificateMigrationRequiresCAForExistingIdentities(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "device migration")
	cleanup, db := RunDB(t, logger, postgres.DEVICE_SCHEMA)
	defer cleanup()
	m := postgres.NewMigrator(logger, db).Goose
	ctx := context.Background()
	const version = int64(20261216120000)
	_, err := m.UpTo(ctx, version-1)
	require.NoError(t, err)
	require.NoError(t, db.Exec(`INSERT INTO devices (id, tenant_id, status, identity_slot)
		VALUES ('retired', '00000000-0000-0000-0000-000000000002', 'DECOMMISSIONED', '{"versions":{"0":"held"}}')`).Error)

	_, err = m.ApplyVersion(ctx, version, true)
	require.ErrorContains(t, err, "ca.certificates is required")

	// An installation with no retired identities has nothing to repair and can start without a CA schema.
	require.NoError(t, db.Exec(`DELETE FROM devices WHERE id = 'retired'`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.NoError(t, err)
}

func TestDecommissionedCertificateMigrationRejectsAmbiguousIdentities(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "device migration")
	cleanup, db := RunDB(t, logger, postgres.DEVICE_SCHEMA)
	defer cleanup()
	m := postgres.NewMigrator(logger, db).Goose
	ctx := context.Background()
	const version = int64(20261216120000)
	_, err := m.UpTo(ctx, version-1)
	require.NoError(t, err)
	require.NoError(t, db.Exec(`CREATE SCHEMA ca; CREATE TABLE ca.certificates (
		serial_number text PRIMARY KEY, status text, revocation_reason text, metadata jsonb,
		subject_common_name text, is_ca boolean)`).Error)
	require.NoError(t, db.Exec(`INSERT INTO devices (id, tenant_id, status, identity_slot)
		VALUES ('retired', '00000000-0000-0000-0000-000000000002', 'DECOMMISSIONED', '{"versions":["missing"]}')`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.ErrorContains(t, err, "invalid identity slot")
	require.NoError(t, db.Exec(`UPDATE devices SET identity_slot = '{"versions":{"0":"missing"}}' WHERE id = 'retired'`).Error)

	require.NoError(t, db.Exec(`INSERT INTO ca.certificates VALUES
		('missing', 'REVOKED', 'CertificateHold', '{"lamassu.io/ca/suspended-by-cascade":"ca-1","lamassu.io/ra/attached-to":{"device_id":"other"}}', 'other', false)`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.ErrorContains(t, err, "ambiguous certificate")
	var marker bool
	require.NoError(t, db.Raw(`SELECT metadata ? 'lamassu.io/ca/suspended-by-cascade' FROM ca.certificates WHERE serial_number = 'missing'`).Scan(&marker).Error)
	require.True(t, marker)

	// Malformed attachment data must not be coerced into a matching ID or silently fall back to the CN.
	require.NoError(t, db.Exec(`UPDATE ca.certificates SET subject_common_name = 'retired',
		metadata = '{"lamassu.io/ca/suspended-by-cascade":"ca-1","lamassu.io/ra/attached-to":"invalid"}'
		WHERE serial_number = 'missing'`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.ErrorContains(t, err, "ambiguous certificate")

	require.NoError(t, db.Exec(`UPDATE devices SET id = '42' WHERE id = 'retired'`).Error)
	require.NoError(t, db.Exec(`UPDATE ca.certificates SET
		metadata = '{"lamassu.io/ca/suspended-by-cascade":"ca-1","lamassu.io/ra/attached-to":{"device_id":42}}'
		WHERE serial_number = 'missing'`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.ErrorContains(t, err, "ambiguous certificate")
	require.NoError(t, db.Exec(`UPDATE devices SET id = 'retired' WHERE id = '42'`).Error)

	// Even if the CN matches, a CA certificate is not a device identity.
	require.NoError(t, db.Exec(`UPDATE ca.certificates SET subject_common_name = 'retired', is_ca = true,
		metadata = '{"lamassu.io/ca/suspended-by-cascade":"ca-1"}' WHERE serial_number = 'missing'`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.ErrorContains(t, err, "ambiguous certificate")

	// An active device also referencing the serial makes the association ambiguous.
	require.NoError(t, db.Exec(`UPDATE ca.certificates SET is_ca = false WHERE serial_number = 'missing'`).Error)
	require.NoError(t, db.Exec(`INSERT INTO devices (id, tenant_id, status, identity_slot)
		VALUES ('active', '00000000-0000-0000-0000-000000000002', 'ACTIVE', '{"versions":{"0":"missing"}}')`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.ErrorContains(t, err, "ambiguous certificate")
	require.NoError(t, db.Exec(`DELETE FROM devices WHERE id = 'active'`).Error)
	_, err = m.ApplyVersion(ctx, version, true)
	require.NoError(t, err)
}
