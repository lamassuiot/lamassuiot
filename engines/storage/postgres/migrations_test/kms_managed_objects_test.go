package migrationstest

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	kmsKeyIdentityVersion = int64(20261124100000)
	managedObjectsVersion = int64(20261201100000)
)

// v4Key is a kms_keys row as the KMS stores it after the key identity migration (PR #886).
type v4Key struct {
	KeyID, EngineID, Name, PublicKey, Digest string
	Aliases, Tags                            string // JSON arrays
	HasPrivateKey                            bool
	Created                                  time.Time
}

// insertV4Key inserts the row and returns the id the database gave it.
func insertV4Key(t *testing.T, con *gorm.DB, k v4Key) string {
	t.Helper()
	if k.Aliases == "" {
		k.Aliases = "[]"
	}
	if k.Tags == "" {
		k.Tags = "[]"
	}
	if k.Created.IsZero() {
		k.Created = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	var id string
	require.NoError(t, con.Raw(`INSERT INTO kms.kms_keys
		(key_id, engine_id, metadata, "name", algorithm, size, public_key, digest, creation_ts, aliases, tags, has_private_key)
		VALUES (?, ?, '{"m":1}', ?, 'ECDSA', 256, ?, ?, ?, ?::jsonb, ?::jsonb, ?) RETURNING id`,
		k.KeyID, k.EngineID, k.Name, k.PublicKey, k.Digest, k.Created, k.Aliases, k.Tags, k.HasPrivateKey).Scan(&id).Error,
		"insert key %s/%s", k.EngineID, k.KeyID)
	return id
}

// kmsAtKeyIdentity starts a database whose kms schema is at the key identity migration, the last one before C2.
func kmsAtKeyIdentity(t *testing.T) (*logrus.Entry, *gorm.DB, func() error) {
	t.Helper()
	logger := chelpers.SetupLogger(config.Info, "test", "test")
	cleanup, con := RunDB(t, logger, kmsDBName)
	m := postgres.NewMigrator(logger, con)
	_, err := m.Goose.UpTo(context.Background(), kmsKeyIdentityVersion)
	require.NoError(t, err)
	return logger, con, cleanup
}

func upToManagedObjects(t *testing.T, logger *logrus.Entry, con *gorm.DB) error {
	t.Helper()
	_, err := postgres.NewMigrator(logger, con).Goose.UpTo(context.Background(), managedObjectsVersion)
	return err
}

func tableExists(t *testing.T, con *gorm.DB, name string) bool {
	t.Helper()
	var exists bool
	require.NoError(t, con.Raw(`SELECT to_regclass(?) IS NOT NULL`, name).Scan(&exists).Error)
	return exists
}

type objectRow struct {
	ID, ObjectType, State, CryptographicAlgorithm string
	EngineID, EngineKeyID, Name, Digest           *string
	CryptographicLength, CryptographicUsageMask   int
}

func object(t *testing.T, con *gorm.DB, id string) objectRow {
	t.Helper()
	var o objectRow
	require.NoError(t, con.Raw(`SELECT id, object_type, state, cryptographic_algorithm, engine_id, engine_key_id, name, digest,
		cryptographic_length, cryptographic_usage_mask FROM kms.managed_objects WHERE id = ?`, id).Scan(&o).Error)
	require.Equal(t, id, o.ID, "object %s", id)
	return o
}

type viewRow struct {
	ID, PublicKeyID, Digest, PublicKey, ObjectType, State string
	EngineID, EngineKeyID, Name                           *string
	HasPrivateKey                                         bool
	CryptographicUsageMask                                int
	Aliases, Tags, Metadata                               string
	CreationTS                                            time.Time
}

func viewRowOf(t *testing.T, con *gorm.DB, id string) viewRow {
	t.Helper()
	var v viewRow
	require.NoError(t, con.Raw(`SELECT id, public_key_id, digest, public_key, object_type, state, engine_id, engine_key_id, name,
		has_private_key, cryptographic_usage_mask, aliases::text AS aliases, tags::text AS tags, metadata::text AS metadata,
		creation_ts FROM kms.kms_keys_view WHERE id = ?`, id).Scan(&v).Error)
	require.Equal(t, id, v.ID, "view row %s", id)
	return v
}

func legacyObject(t *testing.T, con *gorm.DB, engineID, keyID string) string {
	t.Helper()
	var id string
	require.NoError(t, con.Raw(`SELECT object_id FROM kms.legacy_key_ids WHERE engine_id = ? AND key_id = ?`, engineID, keyID).Scan(&id).Error)
	return id
}

func str(s string) *string { return &s }

// Called from TestKMSMigrations, after the key identity migration: a pair, a public-only row and the same old key_id
// in two engines.
func migrationTest_KMS_20261201100000_managed_objects(t *testing.T, logger *logrus.Entry, con *gorm.DB) {
	// the key identity test ends rolled back, and the fixtures of the earlier migrations carry placeholder keys
	require.NoError(t, con.Exec(`DELETE FROM kms_keys`).Error)
	_, err := postgres.NewMigrator(logger, con).Goose.UpTo(context.Background(), kmsKeyIdentityVersion)
	require.NoError(t, err)

	pairPub, pairDigest := kmsKeyFixture(t)
	sharedPub, sharedDigest := kmsKeyFixture(t)
	created := time.Date(2025, 3, 14, 10, 0, 0, 0, time.UTC)

	pairID := insertV4Key(t, con, v4Key{KeyID: pairDigest, EngineID: "e1", Name: "pair-key", PublicKey: pairPub, Digest: pairDigest,
		Aliases: `["a1", "pkcs11:token-id=x;id=y;type=private", "a2"]`, Tags: `["t1", "t2"]`, HasPrivateKey: true, Created: created})
	// the same old key_id in two engines: the live key, and the public key of a deleted CA registered for its certificates
	liveID := insertV4Key(t, con, v4Key{KeyID: "shared", EngineID: "e1", Name: "live", PublicKey: sharedPub, Digest: sharedDigest, HasPrivateKey: true})
	publicOnlyID := insertV4Key(t, con, v4Key{KeyID: "shared", EngineID: "e2", Name: "Root CA", PublicKey: sharedPub, Digest: sharedDigest})

	ApplyMigration(t, logger, con, kmsDBName)

	var count int64
	require.NoError(t, con.Raw(`SELECT count(*) FROM kms.managed_objects`).Scan(&count).Error)
	assert.EqualValues(t, 5, count, "two pairs of objects and one public-only object")

	// the pair: the private object keeps the row's id and digest; the public half is new, without engine and name
	priv := object(t, con, pairID)
	assert.Equal(t, "PrivateKey", priv.ObjectType)
	assert.Equal(t, "Active", priv.State)
	assert.Equal(t, "ECDSA", priv.CryptographicAlgorithm)
	assert.Equal(t, 256, priv.CryptographicLength)
	assert.Equal(t, 12289, priv.CryptographicUsageMask, "Sign|CertificateSign|CRLSign")
	assert.Equal(t, str("e1"), priv.EngineID)
	assert.Equal(t, str(pairDigest), priv.EngineKeyID)
	assert.Equal(t, str("pair-key"), priv.Name)
	assert.Equal(t, str(pairDigest), priv.Digest)

	var publicID string
	require.NoError(t, con.Raw(`SELECT linked_object_id FROM kms.object_links WHERE object_id = ? AND link_type = 'PublicKeyLink'`, pairID).Scan(&publicID).Error)
	require.NotEmpty(t, publicID)
	assert.True(t, chelpers.IsKeyUUID(publicID))
	pub := object(t, con, publicID)
	assert.Equal(t, "PublicKey", pub.ObjectType)
	assert.Equal(t, 2, pub.CryptographicUsageMask, "Verify")
	assert.Nil(t, pub.EngineID)
	assert.Nil(t, pub.EngineKeyID)
	assert.Nil(t, pub.Name, "the public half of a pair has no name")
	var back string
	require.NoError(t, con.Raw(`SELECT linked_object_id FROM kms.object_links WHERE object_id = ? AND link_type = 'PrivateKeyLink'`, publicID).Scan(&back).Error)
	assert.Equal(t, pairID, back, "linked both ways")
	var format, value string
	require.NoError(t, con.Raw(`SELECT key_format_type, key_value FROM kms.public_keys WHERE object_id = ?`, publicID).Row().Scan(&format, &value))
	assert.Equal(t, "X_509", format)
	assert.Equal(t, pairPub, value)

	// the view keeps today's row: one per key, aliases in order (a pkcs11:-shaped alias dropped), tags, dates
	row := viewRowOf(t, con, pairID)
	assert.Equal(t, publicID, row.PublicKeyID)
	assert.Equal(t, str("e1"), row.EngineID)
	assert.True(t, row.HasPrivateKey)
	assert.Equal(t, `["a1", "a2"]`, row.Aliases)
	assert.Equal(t, `["t1", "t2"]`, row.Tags)
	assert.JSONEq(t, `{"m":1}`, row.Metadata)
	assert.Equal(t, pairPub, row.PublicKey)
	assert.True(t, created.Equal(row.CreationTS))

	// the same old key_id in two engines maps to two objects
	assert.Equal(t, pairID, legacyObject(t, con, "e1", pairDigest))
	assert.Equal(t, liveID, legacyObject(t, con, "e1", "shared"))
	assert.Equal(t, publicOnlyID, legacyObject(t, con, "e2", "shared"))

	// a public-only row is one PublicKey object keeping the row's id, name and engine (through legacy_key_ids)
	only := object(t, con, publicOnlyID)
	assert.Equal(t, "PublicKey", only.ObjectType)
	assert.Nil(t, only.EngineID)
	assert.Equal(t, str("Root CA"), only.Name)
	onlyRow := viewRowOf(t, con, publicOnlyID)
	assert.Equal(t, publicOnlyID, onlyRow.PublicKeyID)
	assert.Equal(t, str("e2"), onlyRow.EngineID)
	assert.False(t, onlyRow.HasPrivateKey)

	var viewRows int64
	require.NoError(t, con.Raw(`SELECT count(*) FROM kms.kms_keys_view`).Scan(&viewRows).Error)
	assert.EqualValues(t, 3, viewRows, "one view row per key")
	assert.True(t, tableExists(t, con, "kms.kms_keys"), "kms_keys stays until the next release")
}

func TestManagedObjectsNames(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()

	older := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// generated by the CA service: the older keeps the name, the newer gets the suffix
	pubA, digestA := kmsKeyFixture(t)
	pubB, digestB := kmsKeyFixture(t)
	idA := insertV4Key(t, con, v4Key{KeyID: digestA, EngineID: "e1", Name: "Key For CA CN=X", PublicKey: pubA, Digest: digestA, HasPrivateKey: true, Created: older})
	idB := insertV4Key(t, con, v4Key{KeyID: digestB, EngineID: "e1", Name: "Key For CA CN=X", PublicKey: pubB, Digest: digestB, HasPrivateKey: true, Created: newer})

	// an empty name is no name
	pubE, digestE := kmsKeyFixture(t)
	idE := insertV4Key(t, con, v4Key{KeyID: digestE, EngineID: "e1", Name: "", PublicKey: pubE, Digest: digestE, HasPrivateKey: true})
	pubF, digestF := kmsKeyFixture(t)
	idF := insertV4Key(t, con, v4Key{KeyID: digestF, EngineID: "e1", Name: "", PublicKey: pubF, Digest: digestF, HasPrivateKey: true})

	// a bare CN written by the 3.8 ca-to-kms-migration: the name equals the CN of a certificate with that public key
	caPub := kmsPublicKey(t, opensslCACertPEM)
	caDigest, err := chelpers.StoredPublicKeyDigest(caPub)
	require.NoError(t, err)
	require.NoError(t, con.Exec(`CREATE SCHEMA ca;
		CREATE TABLE ca.certificates (serial_number text PRIMARY KEY, subject_common_name text, certificate text)`).Error)
	require.NoError(t, con.Exec(`INSERT INTO ca.certificates VALUES ('01', 'OpenSSL Imported CA', ?)`,
		base64.StdEncoding.EncodeToString([]byte(opensslCACertPEM))).Error)
	idC1 := insertV4Key(t, con, v4Key{KeyID: caDigest, EngineID: "e1", Name: "OpenSSL Imported CA", PublicKey: caPub, Digest: caDigest, HasPrivateKey: true, Created: older})
	idC2 := insertV4Key(t, con, v4Key{KeyID: caDigest, EngineID: "e2", Name: "OpenSSL Imported CA", PublicKey: caPub, Digest: caDigest, HasPrivateKey: true, Created: newer})

	// a person-set name shared with a generated one (the public key of a deleted CA): the person keeps it, even
	// though the generated one is older
	pubP, digestP := kmsKeyFixture(t)
	pubG, digestG := kmsKeyFixture(t)
	idP := insertV4Key(t, con, v4Key{KeyID: digestP, EngineID: "e1", Name: "Root CA", PublicKey: pubP, Digest: digestP, HasPrivateKey: true, Created: newer})
	idG := insertV4Key(t, con, v4Key{KeyID: digestG, EngineID: "e2", Name: "Root CA", PublicKey: pubG, Digest: digestG, Created: older})

	require.NoError(t, upToManagedObjects(t, logger, con))

	assert.Equal(t, str("Key For CA CN=X"), object(t, con, idA).Name)
	assert.Equal(t, str(chelpers.SuffixKeyName("Key For CA CN=X", idB)), object(t, con, idB).Name)
	assert.Nil(t, object(t, con, idE).Name)
	assert.Nil(t, object(t, con, idF).Name)
	assert.Equal(t, str("OpenSSL Imported CA"), object(t, con, idC1).Name)
	assert.Equal(t, str(chelpers.SuffixKeyName("OpenSSL Imported CA", idC2)), object(t, con, idC2).Name)
	assert.Equal(t, str("Root CA"), object(t, con, idP).Name)
	assert.Equal(t, str(chelpers.SuffixKeyName("Root CA", idG)), object(t, con, idG).Name)
}

func TestManagedObjectsPersonSetDuplicatesAbort(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()

	pubA, digestA := kmsKeyFixture(t)
	pubB, digestB := kmsKeyFixture(t)
	insertV4Key(t, con, v4Key{KeyID: digestA, EngineID: "e1", Name: "payments", PublicKey: pubA, Digest: digestA, HasPrivateKey: true})
	insertV4Key(t, con, v4Key{KeyID: digestB, EngineID: "e2", Name: "payments", PublicKey: pubB, Digest: digestB, HasPrivateKey: true})

	err := upToManagedObjects(t, logger, con)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"payments"`)
	assert.False(t, tableExists(t, con, "kms.managed_objects"), "nothing is created")
}

func TestManagedObjectsGuards(t *testing.T) {
	cases := map[string]struct {
		setup func(t *testing.T, con *gorm.DB)
		want  string
	}{
		"public key that does not decode": {func(t *testing.T, con *gorm.DB) {
			_, digest := kmsKeyFixture(t)
			insertV4Key(t, con, v4Key{KeyID: "bad-key", EngineID: "e1", Name: "bad", PublicKey: "bm90LWEta2V5", Digest: digest, HasPrivateKey: true})
		}, "bad-key"},
		"public key that disagrees with its size": {func(t *testing.T, con *gorm.DB) {
			pub, digest := kmsKeyFixture(t)
			insertV4Key(t, con, v4Key{KeyID: "wrong-size", EngineID: "e1", Name: "w", PublicKey: pub, Digest: digest, HasPrivateKey: true})
			require.NoError(t, con.Exec(`UPDATE kms.kms_keys SET size = 384 WHERE key_id = 'wrong-size'`).Error)
		}, "wrong-size"},
		"alias shared by two keys": {func(t *testing.T, con *gorm.DB) {
			pubA, digestA := kmsKeyFixture(t)
			pubB, digestB := kmsKeyFixture(t)
			insertV4Key(t, con, v4Key{KeyID: digestA, EngineID: "e1", Name: "a", PublicKey: pubA, Digest: digestA, Aliases: `["twice"]`, HasPrivateKey: true})
			insertV4Key(t, con, v4Key{KeyID: digestB, EngineID: "e1", Name: "b", PublicKey: pubB, Digest: digestB, Aliases: `["twice"]`, HasPrivateKey: true})
		}, `"twice"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			logger, con, cleanup := kmsAtKeyIdentity(t)
			defer cleanup()
			c.setup(t, con)
			err := upToManagedObjects(t, logger, con)
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
			assert.False(t, tableExists(t, con, "kms.managed_objects"))
		})
	}
}

// Rows written to kms_keys after the kms migration (by ca-to-kms-migration or ca/20261030120000) are converted by
// kms.convert_pending_keys(), which the ca and va migrations call.
func TestConvertPendingKeysLaterRows(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()

	pub, digest := kmsKeyFixture(t)
	insertV4Key(t, con, v4Key{KeyID: digest, EngineID: "e1", Name: "Root CA", PublicKey: pub, Digest: digest, HasPrivateKey: true})
	require.NoError(t, upToManagedObjects(t, logger, con))

	// the public key of a deleted CA, named after its CN, which another key already has
	latePub, lateDigest := kmsKeyFixture(t)
	lateID := insertV4Key(t, con, v4Key{KeyID: "late", EngineID: "e2", Name: "Root CA", PublicKey: latePub, Digest: lateDigest})

	var converted int
	require.NoError(t, con.Raw(`SELECT kms.convert_pending_keys()`).Scan(&converted).Error)
	assert.Equal(t, 1, converted)
	assert.Equal(t, str(chelpers.SuffixKeyName("Root CA", lateID)), object(t, con, lateID).Name)
	assert.Equal(t, lateID, legacyObject(t, con, "e2", "late"))

	require.NoError(t, con.Raw(`SELECT kms.convert_pending_keys()`).Scan(&converted).Error)
	assert.Equal(t, 0, converted, "converted rows are skipped")

	// a person-set name that collides cannot be renamed for the operator
	personPub, personDigest := kmsKeyFixture(t)
	insertV4Key(t, con, v4Key{KeyID: personDigest, EngineID: "e1", Name: "Root CA", PublicKey: personPub, Digest: personDigest, HasPrivateKey: true})
	err := con.Exec(`SELECT kms.convert_pending_keys()`).Error
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "Root CA"), err.Error())
}

// A key deleted after the conversion keeps its legacy_key_ids entry: a later convert_pending_keys() (run by the ca and
// va migrations, or by the next release) must not bring it back from the frozen kms_keys, and resolving its old
// identifier finds nothing.
func TestConvertPendingKeysDoesNotResurrectDeletedKeys(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()

	pub, digest := kmsKeyFixture(t)
	id := insertV4Key(t, con, v4Key{KeyID: digest, EngineID: "e1", Name: "gone", PublicKey: pub, Digest: digest, HasPrivateKey: true})
	require.NoError(t, upToManagedObjects(t, logger, con))

	require.NoError(t, con.Exec(`DELETE FROM managed_objects WHERE id IN (SELECT linked_object_id FROM object_links WHERE object_id = ?)`, id).Error)
	require.NoError(t, con.Exec(`DELETE FROM managed_objects WHERE id = ?`, id).Error)

	var converted int
	require.NoError(t, con.Raw(`SELECT kms.convert_pending_keys()`).Scan(&converted).Error)
	assert.Equal(t, 0, converted, "a deleted key is not converted again")
	var objects int64
	require.NoError(t, con.Raw(`SELECT count(*) FROM managed_objects`).Scan(&objects).Error)
	assert.Zero(t, objects)

	var marker int64
	require.NoError(t, con.Raw(`SELECT count(*) FROM legacy_key_ids WHERE engine_id = 'e1' AND key_id = ? AND object_id IS NULL`, digest).Scan(&marker).Error)
	assert.Equal(t, int64(1), marker, "the entry stays, without object, as the record that the row was converted")
}

// The certificates are read only to classify the names several keys share: an installation with no duplicated name
// (the usual one, with any number of device certificates) is converted without reading ca.certificates. A table that
// cannot be read as the conversion would read it shows whether it was.
func TestManagedObjectsReadsCertificatesOnlyForSharedNames(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()

	require.NoError(t, con.Exec(`CREATE SCHEMA IF NOT EXISTS ca`).Error)
	require.NoError(t, con.Exec(`CREATE TABLE ca.certificates (serial_number text)`).Error) // no certificate column
	for _, name := range []string{"one", "two"} {
		pub, digest := kmsKeyFixture(t)
		insertV4Key(t, con, v4Key{KeyID: digest, EngineID: "e1", Name: name, PublicKey: pub, Digest: digest, HasPrivateKey: true})
	}
	require.NoError(t, upToManagedObjects(t, logger, con))
}

// 3.8 could store an alias twice on the same key (two identical "add" operations in one patch): that key does not share
// it with another one, so the conversion goes on, as the upgrade check (K3) says.
func TestManagedObjectsAliasRepeatedOnOneKey(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()

	pub, digest := kmsKeyFixture(t)
	id := insertV4Key(t, con, v4Key{KeyID: digest, EngineID: "e1", Name: "twice", PublicKey: pub, Digest: digest,
		HasPrivateKey: true, Aliases: `["same", "same"]`})
	require.NoError(t, upToManagedObjects(t, logger, con))
	assert.JSONEq(t, `["same", "same"]`, viewRowOf(t, con, id).Aliases)
}

// A private key object links to one public key object and a public key object to one private key object: two imports
// completing the same public key at once, or any other writer, cannot leave a key with two halves.
func TestObjectLinksOnePerKind(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()

	pub1, digest1 := kmsKeyFixture(t)
	id1 := insertV4Key(t, con, v4Key{KeyID: digest1, EngineID: "e1", Name: "one", PublicKey: pub1, Digest: digest1, HasPrivateKey: true})
	pub2, digest2 := kmsKeyFixture(t)
	id2 := insertV4Key(t, con, v4Key{KeyID: digest2, EngineID: "e1", Name: "two", PublicKey: pub2, Digest: digest2, HasPrivateKey: true})
	require.NoError(t, upToManagedObjects(t, logger, con))
	publicOfOne := viewRowOf(t, con, id1).PublicKeyID

	err := con.Exec(`INSERT INTO object_links (object_id, link_type, linked_object_id) VALUES (?, 'PrivateKeyLink', ?)`, publicOfOne, id2).Error
	assert.ErrorContains(t, err, "object_links_one_private_idx", "a public key object has one private key object")

	err = con.Exec(`INSERT INTO object_links (object_id, link_type, linked_object_id) VALUES (?, 'PublicKeyLink', ?)`, id2, publicOfOne).Error
	assert.ErrorContains(t, err, "object_links_one_public_idx", "a private key object has one public key object")
}

// When a person-set name and a generated one first meet among the pending rows, the person-set name wins whatever the
// rows' order: the generated one is suffixed (PR review F9).
func TestConvertPendingKeysPersonNameWinsInTheSameBatch(t *testing.T) {
	logger, con, cleanup := kmsAtKeyIdentity(t)
	defer cleanup()
	require.NoError(t, upToManagedObjects(t, logger, con))

	// the public-only row sorts first by (engine_id, key_id)
	pubPub, pubDigest := kmsKeyFixture(t)
	pubID := insertV4Key(t, con, v4Key{KeyID: "aaa-public", EngineID: "e1", Name: "MyCA", PublicKey: pubPub, Digest: pubDigest})
	personPub, personDigest := kmsKeyFixture(t)
	personID := insertV4Key(t, con, v4Key{KeyID: "zzz-person", EngineID: "e1", Name: "MyCA", PublicKey: personPub, Digest: personDigest, HasPrivateKey: true})

	var converted int
	require.NoError(t, con.Raw(`SELECT kms.convert_pending_keys()`).Scan(&converted).Error)
	assert.Equal(t, 2, converted)
	assert.Equal(t, str("MyCA"), object(t, con, personID).Name, "the person-set name is kept")
	assert.Equal(t, str(chelpers.SuffixKeyName("MyCA", pubID)), object(t, con, pubID).Name)
}
