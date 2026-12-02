package postgrestest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	postgres "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDigest is the digest of the placeholder public keys these tests store: the storage derives the digest of a
// real public key itself, and cannot of one that is not.
func fakeDigest(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// newKMSAndCertStores starts Postgres with the KMS and CA schemas, migrated in the order the CA needs:
// its certificates reference the keys of the KMS.
func newKMSAndCertStores(t *testing.T) (*PostgresSuite, storage.KMSKeysRepo, storage.CertificatesRepo) {
	t.Helper()
	cfg, suite := BeforeSuite([]string{postgres.KMS_SCHEMA, postgres.CA_SCHEMA}, false)
	t.Cleanup(suite.AfterSuite)

	logger := helpers.SetupLogger(config.Info, "PostgreSQL", "Test")
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.KMS_SCHEMA))
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.CA_SCHEMA))

	kmsStore, err := postgres.NewKMSPostgresRepository(logger, suite.DB[postgres.KMS_SCHEMA])
	require.NoError(t, err)
	certStore, err := postgres.NewCertificateRepository(logger, suite.DB[postgres.CA_SCHEMA])
	require.NoError(t, err)
	return &suite, kmsStore, certStore
}

// testKeyID is the id a test key named name in engineID gets: deterministic, so tests can reference the key by its
// engine and name as they did before keys had ids (C2).
func testKeyID(engineID, name string) string {
	sum := sha256.Sum256([]byte(engineID + "/" + name))
	h := hex.EncodeToString(sum[:16])
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:32]
}

// insertTestKey stores a key pair named name in engineID, under testKeyID(engineID, name), and returns that id.
func insertTestKey(t *testing.T, store storage.KMSKeysRepo, engineID, name string) string {
	t.Helper()
	id := testKeyID(engineID, name)
	_, err := store.Insert(context.Background(), &models.Key{
		ID: id, EngineID: engineID, EngineKeyID: name, Name: engineID + "/" + name, Algorithm: "ECDSA", Size: 256,
		PublicKey: "pub-" + name, Digest: fakeDigest(name), HasPrivateKey: true,
		CreationTS: time.Now().UTC().Truncate(time.Second), Aliases: []string{}, Tags: []string{}, Metadata: map[string]any{},
	})
	require.NoError(t, err)
	return id
}

// insertTestPublicKey stores a public-only key named name, under testKeyID(engineID, name).
func insertTestPublicKey(t *testing.T, store storage.KMSKeysRepo, engineID, name string) string {
	t.Helper()
	id := testKeyID(engineID, name)
	_, err := store.Insert(context.Background(), &models.Key{
		ID: id, Name: engineID + "/" + name, Algorithm: "ECDSA", Size: 256, PublicKey: "pub-" + name, Digest: fakeDigest(name),
		CreationTS: time.Now().UTC().Truncate(time.Second),
	})
	require.NoError(t, err)
	return id
}

// deleteTestKey deletes the test key named name in engineID.
func deleteTestKey(store storage.KMSKeysRepo, engineID, name string) error {
	return store.DeleteWith(context.Background(), testKeyID(engineID, name), func() error { return nil })
}

// certificateKeyID is the key reference of a test certificate whose key is the test key named name in engineID.
func certificateKeyID(engineID, name string) string {
	if name == "" {
		return ""
	}
	return testKeyID(engineID, name)
}

func newTestCertificate(t *testing.T, serial int, engineID, keyID string) *models.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(serial)), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &models.Certificate{
		SerialNumber: fmt.Sprintf("%02x", parsed.SerialNumber),
		Certificate:  (*models.X509Certificate)(parsed),
		Status:       models.StatusActive,
		Subject:      models.Subject{CommonName: "leaf"},
		Issuer:       models.Subject{CommonName: "leaf"},
		ValidFrom:    parsed.NotBefore,
		ValidTo:      parsed.NotAfter,
		Metadata:     map[string]any{},
		Extensions:   models.CertificateExtensions{ExtendedKeyUsage: []models.X509ExtKeyUsage{}},
		Type:         models.CertificateTypeManaged,
		EngineID:     engineID,
		KeyID:        certificateKeyID(engineID, keyID),
	}
}

// A certificate references the KMS key it uses through (engine_id, key_id): the database refuses to
// delete a key a certificate still references, and to store a certificate for a key the KMS does not hold.
func TestCertificateKeyForeignKey(t *testing.T) {
	suite, kmsStore, certStore := newKMSAndCertStores(t)
	ctx := context.Background()
	serial := 0
	newCertificate := func(engineID, keyID string) *models.Certificate {
		serial++
		return newTestCertificate(t, serial, engineID, keyID)
	}

	t.Run("a certificate for a key the KMS does not hold is refused", func(t *testing.T) {
		_, err := certStore.Insert(ctx, newCertificate("e1", "nope"))
		require.ErrorIs(t, err, errs.ErrKeyNotFound)
	})

	t.Run("a certificate without a key stores a NULL key_id and keeps its empty engine_id", func(t *testing.T) {
		cert := newCertificate("", "")
		_, err := certStore.Insert(ctx, cert)
		require.NoError(t, err)

		// engine_id stays as it always was, so the string filters on it keep their meaning
		var keyIsNull, engineIsEmpty bool
		row := suite.DB[postgres.CA_SCHEMA].Raw(`SELECT key_id IS NULL, COALESCE(engine_id = '', false) FROM certificates WHERE serial_number = ?`, cert.SerialNumber).Row()
		require.NoError(t, row.Scan(&keyIsNull, &engineIsEmpty))
		assert.True(t, keyIsNull)
		assert.True(t, engineIsEmpty)

		exists, stored, err := certStore.SelectExistsBySerialNumber(ctx, cert.SerialNumber)
		require.NoError(t, err)
		require.True(t, exists)
		assert.Empty(t, stored.EngineID)
		assert.Empty(t, stored.KeyID)
	})

	t.Run("a key a certificate references cannot be deleted", func(t *testing.T) {
		insertTestKey(t, kmsStore, "e1", "referenced")
		cert := newCertificate("e1", "referenced")
		_, err := certStore.Insert(ctx, cert)
		require.NoError(t, err)

		require.ErrorIs(t, deleteTestKey(kmsStore, "e1", "referenced"), errs.ErrKeyInUse)

		require.NoError(t, certStore.Delete(ctx, cert.SerialNumber))
		require.NoError(t, deleteTestKey(kmsStore, "e1", "referenced"))
	})

	t.Run("a certificate with an engine and no key is stored and updatable", func(t *testing.T) {
		cert := newCertificate("e1", "")
		_, err := certStore.Insert(ctx, cert)
		require.NoError(t, err)

		cert.Status = models.StatusRevoked
		_, err = certStore.Update(ctx, cert)
		require.NoError(t, err)
	})
}

// Callers such as ImportCA turn a concurrent insert of the same certificate into their own conflict error,
// so the store must report it as one instead of a raw database error.
func TestCertificateInsertReportsADuplicateSerialNumber(t *testing.T) {
	_, _, certStore := newKMSAndCertStores(t)
	cert := newTestCertificate(t, 1, "", "")
	_, err := certStore.Insert(context.Background(), cert)
	require.NoError(t, err)

	_, err = certStore.Insert(context.Background(), newTestCertificate(t, 1, "", ""))
	require.ErrorIs(t, err, errs.ErrCertificateAlreadyExists)
}

// DeleteWith deletes the key row and runs the engine delete in the same transaction, after the row: an
// engine copy is never destroyed for a key a certificate uses.
func TestKMSStoreDeleteWith(t *testing.T) {
	_, kmsStore, certStore := newKMSAndCertStores(t)
	ctx := context.Background()

	t.Run("a key a certificate references keeps its row and its engine copy", func(t *testing.T) {
		insertTestKey(t, kmsStore, "e1", "in-use")
		_, err := certStore.Insert(ctx, newTestCertificate(t, 1, "e1", "in-use"))
		require.NoError(t, err)

		engineDeleted := false
		err = kmsStore.DeleteWith(ctx, testKeyID("e1", "in-use"), func() error { engineDeleted = true; return nil })
		require.ErrorIs(t, err, errs.ErrKeyInUse)
		assert.False(t, engineDeleted, "the engine copy of a key in use must not be touched")

		exists, _, err := kmsStore.SelectExistsByID(ctx, testKeyID("e1", "in-use"))
		require.NoError(t, err)
		assert.True(t, exists)
	})

	t.Run("a failed engine delete keeps the row", func(t *testing.T) {
		insertTestKey(t, kmsStore, "e1", "engine-fails")

		err := kmsStore.DeleteWith(ctx, testKeyID("e1", "engine-fails"), func() error { return errors.New("engine unavailable") })
		require.ErrorContains(t, err, "engine unavailable")

		exists, _, err := kmsStore.SelectExistsByID(ctx, testKeyID("e1", "engine-fails"))
		require.NoError(t, err)
		assert.True(t, exists)
	})

	t.Run("a free key loses its row and its engine copy", func(t *testing.T) {
		insertTestKey(t, kmsStore, "e1", "free")

		engineDeleted := false
		require.NoError(t, kmsStore.DeleteWith(ctx, testKeyID("e1", "free"), func() error { engineDeleted = true; return nil }))
		assert.True(t, engineDeleted)

		exists, _, err := kmsStore.SelectExistsByID(ctx, testKeyID("e1", "free"))
		require.NoError(t, err)
		assert.False(t, exists)
	})

	t.Run("an unknown key is not found and the engine is not touched", func(t *testing.T) {
		engineDeleted := false
		err := kmsStore.DeleteWith(ctx, testKeyID("e1", "ghost"), func() error { engineDeleted = true; return nil })
		require.ErrorIs(t, err, errs.ErrKeyNotFound)
		assert.False(t, engineDeleted)
	})
}
