package migrationstest

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	postgres_test "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/test"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	postgresDriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
)

const (
	caCertificatesViewVersion = int64(20261104130000)
	caKeyObjectVersion        = int64(20261201110000)
	vaCRLSettingsVersion      = int64(20261111120000)
	vaSignerObjectVersion     = int64(20261201120000)
)

// c2World is one database with the real kms, ca and va schemas, each reached by its own connection, as goose-lamassu
// migrates them.
type c2World struct {
	t      *testing.T
	logger *logrus.Entry
	db     map[string]*gorm.DB
}

func newC2World(t *testing.T) (*c2World, func() error) {
	t.Helper()
	logger := chelpers.SetupLogger(config.Info, "test", "c2")
	cleanup, cfg, err := postgres_test.RunPostgresDocker(map[string]string{"kms": "", "ca": "", "va": ""}, false)
	require.NoError(t, err)
	w := &c2World{t: t, logger: logger, db: map[string]*gorm.DB{}}
	for _, schema := range []string{"kms", "ca", "va"} {
		dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=pki port=%d search_path=%s sslmode=disable",
			cfg.Hostname, cfg.Username, cfg.Password, cfg.Port, schema)
		con, err := gorm.Open(postgresDriver.New(postgresDriver.Config{DSN: dsn, PreferSimpleProtocol: true}),
			&gorm.Config{Logger: postgres.NewGormLogger(logger)})
		require.NoError(t, err)
		require.NoError(t, con.Exec("CREATE SCHEMA IF NOT EXISTS "+schema).Error)
		w.db[schema] = con
	}
	return w, cleanup
}

func (w *c2World) upTo(schema string, version int64) error {
	_, err := postgres.NewMigrator(w.logger, w.db[schema]).Goose.UpTo(context.Background(), version)
	return err
}

// beforeC2 migrates the three schemas to their last version before C2.
func (w *c2World) beforeC2() {
	w.t.Helper()
	require.NoError(w.t, w.upTo("kms", kmsKeyIdentityVersion))
	require.NoError(w.t, w.upTo("ca", caCertificatesViewVersion))
	require.NoError(w.t, w.upTo("va", vaCRLSettingsVersion))
}

func (w *c2World) certificate(serial, engineID, keyID string) {
	w.t.Helper()
	opensslCert := base64.StdEncoding.EncodeToString([]byte(opensslCACertPEM))
	require.NoError(w.t, w.db["ca"].Exec(`INSERT INTO certificates
		(serial_number, metadata, issuer_meta_serial_number, issuer_meta_id, issuer_meta_level, status, certificate, key_meta_type, key_meta_bits, key_meta_strength,
		subject_common_name, subject_organization, subject_organization_unit, subject_country, subject_state, subject_locality,
		valid_from, valid_to, revocation_timestamp, revocation_reason, "type", engine_id, key_id, is_ca)
		VALUES (?, '{}', ?, 'x', 0, 'ACTIVE', ?, 'ECDSA', 256, 'HIGH', 'C2', '', '', '', '', '',
		now(), now() + interval '1 day', '0001-01-01', 'Unspecified', 'MANAGED', NULLIF(?, ''), NULLIF(?, ''), false)`,
		serial, serial, opensslCert, engineID, keyID).Error, "insert certificate %s", serial)
}

func (w *c2World) key(k v4Key) string {
	w.t.Helper()
	return insertV4Key(w.t, w.db["kms"], k)
}

func (w *c2World) certificateKey(serial string) *string {
	w.t.Helper()
	var keyID *string
	require.NoError(w.t, w.db["ca"].Raw(`SELECT key_id FROM certificates WHERE serial_number = ?`, serial).Scan(&keyID).Error)
	return keyID
}

func (w *c2World) hasPrivateKey(serial string) bool {
	w.t.Helper()
	var has bool
	require.NoError(w.t, w.db["ca"].Raw(`SELECT has_private_key FROM certificates_view WHERE serial_number = ?`, serial).Scan(&has).Error)
	return has
}

func TestCertificateKeyObjectMigration(t *testing.T) {
	w, cleanup := newC2World(t)
	defer cleanup()
	w.beforeC2()

	pairPub, pairDigest := kmsKeyFixture(t)
	sharedPub, sharedDigest := kmsKeyFixture(t)
	pairID := w.key(v4Key{KeyID: pairDigest, EngineID: "e1", Name: "pair", PublicKey: pairPub, Digest: pairDigest, HasPrivateKey: true})
	liveID := w.key(v4Key{KeyID: "shared", EngineID: "e1", Name: "live", PublicKey: sharedPub, Digest: sharedDigest, HasPrivateKey: true})
	deletedCAID := w.key(v4Key{KeyID: "shared", EngineID: "e2", Name: "Root CA", PublicKey: sharedPub, Digest: sharedDigest})

	w.certificate("c-pair", "e1", pairDigest)
	w.certificate("c-live", "e1", "shared")
	w.certificate("c-deleted-ca", "e2", "shared")
	w.certificate("c-no-key", "", "")

	require.NoError(t, w.upTo("kms", managedObjectsVersion))
	require.NoError(t, w.upTo("ca", caKeyObjectVersion))

	assert.Equal(t, &pairID, w.certificateKey("c-pair"))
	assert.Equal(t, &liveID, w.certificateKey("c-live"), "the same old key_id in two engines maps to the key of each engine")
	assert.Equal(t, &deletedCAID, w.certificateKey("c-deleted-ca"))
	assert.Nil(t, w.certificateKey("c-no-key"))

	assert.True(t, w.hasPrivateKey("c-pair"))
	assert.True(t, w.hasPrivateKey("c-live"))
	assert.False(t, w.hasPrivateKey("c-deleted-ca"))
	assert.False(t, w.hasPrivateKey("c-no-key"))

	// the foreign key now points at the managed object
	err := w.db["kms"].Exec(`DELETE FROM managed_objects WHERE id = ?`, deletedCAID).Error
	assert.ErrorContains(t, err, "certificates_key_fk")

	// a public object linked to a private one (a completed pair) has a private key
	completedID := "0d9e8f7a-6b5c-4d3e-a2f1-e0d9c8b7a6f5"
	require.NoError(t, w.db["kms"].Exec(`INSERT INTO managed_objects (id, object_type, engine_id, engine_key_id, state,
		cryptographic_algorithm, cryptographic_length, cryptographic_usage_mask, digest, sensitive, extractable, never_extractable, always_sensitive)
		VALUES (?, 'PrivateKey', 'e2', 'revived', 'Active', 'ECDSA', 256, 12289, ?, false, false, true, false)`, completedID, sharedDigest).Error)
	require.NoError(t, w.db["kms"].Exec(`INSERT INTO object_links VALUES (?, 'PublicKeyLink', ?), (?, 'PrivateKeyLink', ?)`,
		completedID, deletedCAID, deletedCAID, completedID).Error)
	assert.True(t, w.hasPrivateKey("c-deleted-ca"), "the certificate of a revived CA key")
}

// Rows written to kms_keys after the kms migration (ca-to-kms-migration run after kms) are converted by the ca
// migration, and the certificates that point at them are re-pointed (Review Focus 1).
func TestCertificateKeyObjectConvertsLateRows(t *testing.T) {
	w, cleanup := newC2World(t)
	defer cleanup()
	w.beforeC2()
	require.NoError(t, w.upTo("kms", managedObjectsVersion))

	latePub, lateDigest := kmsKeyFixture(t)
	lateID := w.key(v4Key{KeyID: lateDigest, EngineID: "e1", Name: "Key For CA CN=Late (imported)", PublicKey: latePub, Digest: lateDigest, HasPrivateKey: true})
	w.certificate("c-late", "e1", lateDigest)

	require.NoError(t, w.upTo("ca", caKeyObjectVersion))
	assert.Equal(t, &lateID, w.certificateKey("c-late"))
	assert.True(t, w.hasPrivateKey("c-late"))
}

func TestCertificateKeyObjectAbortsOnUnmappedKey(t *testing.T) {
	w, cleanup := newC2World(t)
	defer cleanup()
	w.beforeC2()
	require.NoError(t, w.upTo("kms", managedObjectsVersion))

	// a certificate whose key reference has no row (only possible with the foreign key out of the way)
	require.NoError(t, w.db["ca"].Exec(`ALTER TABLE certificates DROP CONSTRAINT certificates_key_fk`).Error)
	w.certificate("c-orphan", "e9", "nowhere")

	err := w.upTo("ca", caKeyObjectVersion)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "c-orphan")
	assert.Equal(t, "nowhere", *w.certificateKey("c-orphan"), "nothing changed")
}

func TestCRLSettingsSignerObjectMigration(t *testing.T) {
	w, cleanup := newC2World(t)
	defer cleanup()
	w.beforeC2()

	pub, digest := kmsKeyFixture(t)
	keyID := w.key(v4Key{KeyID: digest, EngineID: "e1", Name: "signer", PublicKey: pub, Digest: digest, HasPrivateKey: true})
	w.certificate("signer-cert", "e1", digest)
	require.NoError(t, w.db["va"].Exec(`INSERT INTO crl_settings (ca_id, signer_serial_number, signer_engine_id, signer_key_id, status)
		VALUES ('ca-active', 'signer-cert', 'e1', ?, 'ACTIVE'), ('ca-final', 'signer-cert', NULL, NULL, 'FINAL'),
		       ('ca-archived', NULL, NULL, NULL, 'ARCHIVED')`, digest).Error)

	require.NoError(t, w.upTo("kms", managedObjectsVersion))
	require.NoError(t, w.upTo("ca", caKeyObjectVersion))
	require.NoError(t, w.upTo("va", vaSignerObjectVersion))

	signer := func(caID string) *string {
		var k *string
		require.NoError(t, w.db["va"].Raw(`SELECT signer_key_id FROM crl_settings WHERE ca_id = ?`, caID).Scan(&k).Error)
		return k
	}
	assert.Equal(t, &keyID, signer("ca-active"))
	assert.Nil(t, signer("ca-final"))
	assert.Nil(t, signer("ca-archived"))

	var columns int64
	require.NoError(t, w.db["va"].Raw(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'va' AND table_name = 'crl_settings' AND column_name = 'signer_engine_id'`).Scan(&columns).Error)
	assert.Zero(t, columns, "signer_engine_id is gone")

	err := w.db["kms"].Exec(`DELETE FROM managed_objects WHERE id = ?`, keyID).Error
	assert.Error(t, err, "the CRL signer and the certificate keep their key")

	// one column now decides the status rule
	err = w.db["va"].Exec(`INSERT INTO crl_settings (ca_id, signer_serial_number, signer_key_id, status) VALUES ('bad', 'signer-cert', NULL, 'ACTIVE')`).Error
	assert.ErrorContains(t, err, "crl_settings_signer_by_status")
}

// goose-lamassu and the services migrate the ca schema to the end before the va schema, so va/20261111120000 runs on
// certificates that already reference their key by its managed object id (ca/20261201110000): it finds the signer key
// back through kms.legacy_key_ids, and va/20261201120000 maps it to the object.
func TestCRLSettingsMigrationAfterCertificateKeyObject(t *testing.T) {
	w, cleanup := newC2World(t)
	defer cleanup()
	require.NoError(t, w.upTo("kms", kmsKeyIdentityVersion))
	require.NoError(t, w.upTo("ca", caCertificatesViewVersion))
	require.NoError(t, w.upTo("va", vaCRLSettingsVersion-1))

	pub, digest := kmsKeyFixture(t)
	keyID := w.key(v4Key{KeyID: digest, EngineID: "e1", Name: "signer", PublicKey: pub, Digest: digest, HasPrivateKey: true})
	w.certificate("signer-cert", "e1", digest)
	require.NoError(t, w.db["ca"].Exec(`UPDATE certificates SET subject_key_id = 'role-ski' WHERE serial_number = 'signer-cert'`).Error)
	require.NoError(t, w.db["ca"].Exec(`INSERT INTO ca_certificates (id, serial_number) VALUES ('ca-1', 'signer-cert')`).Error)
	require.NoError(t, w.db["va"].Exec(`INSERT INTO va_role (ca_ski, crl_signer_certificate_serial_number, crl_validity, crl_refresh_interval,
			crl_regenerate_on_revoke, latest_crl_version, latest_crl_valid_from, latest_crl_valid_until)
		VALUES ('role-ski', 'signer-cert', '168h0m0s', '166h0m0s', true, 3, now(), now() + interval '7 days')`).Error)

	require.NoError(t, w.upTo("kms", managedObjectsVersion))
	require.NoError(t, w.upTo("ca", caKeyObjectVersion))
	require.Equal(t, &keyID, w.certificateKey("signer-cert"), "the certificate references the managed object")
	require.NoError(t, w.upTo("va", vaSignerObjectVersion))

	var settings struct {
		Status      string
		SignerKeyID *string
	}
	require.NoError(t, w.db["va"].Raw(`SELECT status, signer_key_id FROM crl_settings WHERE ca_id = 'ca-1'`).Scan(&settings).Error)
	assert.Equal(t, "ACTIVE", settings.Status)
	assert.Equal(t, &keyID, settings.SignerKeyID)
}
