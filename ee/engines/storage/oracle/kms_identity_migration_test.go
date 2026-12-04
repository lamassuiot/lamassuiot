// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package oracle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	coreconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle/config"
	"github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle/migrations"
)

var keyIDShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// testStoredPublicKey returns a fresh public key the way the KMS stores it, the base64 of a PEM "PUBLIC KEY"
// block, and its digest.
func testStoredPublicKey(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	stored := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	digest, err := chelpers.StoredPublicKeyDigest(stored)
	if err != nil {
		t.Fatal(err)
	}
	return stored, digest
}

// fakeDigest gives a test key whose public key is not a real one a digest of the right shape.
func fakeDigest(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// openEmptyMigrationSchema connects to the test schema, requires it to hold no Lamassu objects and drops what the
// test creates when it ends.
func openEmptyMigrationSchema(t *testing.T, ctx context.Context) *sql.DB {
	t.Helper()
	address := os.Getenv("LAMASSU_TEST_ORACLE_CONNECT_STRING")
	if address == "" {
		t.Skip("LAMASSU_TEST_ORACLE_CONNECT_STRING is not set")
	}
	pool, err := openDB(ctx, config.Config{ConnectString: address, Username: os.Getenv("LAMASSU_TEST_ORACLE_USERNAME"), Password: coreconfig.Password(os.Getenv("LAMASSU_TEST_ORACLE_PASSWORD")), MaxOpenConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	var existing int
	if err := pool.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_tables WHERE table_name IN ('KMS_KEYS','LAMASSU_SCHEMA_MIGRATIONS')`).Scan(&existing); err != nil || existing != 0 {
		_ = pool.Close()
		t.Fatalf("test requires an empty schema: existing=%d error=%v", existing, err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = pool.ExecContext(ctx, "DROP VIEW certificates_view")
		_, _ = pool.ExecContext(ctx, "DROP TYPE lamassu_json_sort_key FORCE")
		for _, name := range []string{"device_groups", "device_events", "devices", "subscriptions", "events", "dms", "crl_settings", "issuance_profiles", "ca_certificates", "certificates", "kms_keys", "lamassu_locks", "lamassu_schema_migrations", "lamassu_migration_lock"} {
			_, _ = pool.ExecContext(ctx, "DROP TABLE "+name+" PURGE")
		}
		_ = pool.Close()
	})
	return pool
}

// beforeKeyIdentity is the migration plan as it was before KMS keys had an id and a digest.
func beforeKeyIdentity(t *testing.T) []migrations.Migration {
	t.Helper()
	plan := migrations.Plan()
	for i, m := range plan {
		if m.Name == "kms key identity" {
			return plan[:i]
		}
	}
	t.Fatal("the migration plan has no kms key identity migration")
	return nil
}

func insertKeyRow(t *testing.T, ctx context.Context, pool *sql.DB, keyID, engineID, publicKey string) {
	t.Helper()
	if _, err := pool.ExecContext(ctx, `INSERT INTO kms_keys (key_id, engine_id, name, algorithm, "SIZE", public_key, creation_ts)
		VALUES (:1, :2, 'k', 'ECDSA', 256, :3, SYSTIMESTAMP)`, keyID, engineID, publicKey); err != nil {
		t.Fatalf("insert key %s/%s: %v", keyID, engineID, err)
	}
}

func TestOracleKMSKeyIdentityMigration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	pool := openEmptyMigrationSchema(t, ctx)

	if err := migrations.Apply(ctx, pool, beforeKeyIdentity(t)); err != nil {
		t.Fatal(err)
	}
	publicKey, digest := testStoredPublicKey(t)
	insertKeyRow(t, ctx, pool, "existing", "engine-a", publicKey)
	insertKeyRow(t, ctx, pool, "existing", "engine-b", publicKey)

	if err := migrations.Apply(ctx, pool, migrations.Plan()); err != nil {
		t.Fatalf("apply the kms key identity migration: %v", err)
	}

	rows, err := pool.QueryContext(ctx, `SELECT engine_id, id, digest FROM kms_keys ORDER BY engine_id`)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for rows.Next() {
		var engineID, id, gotDigest string
		if err := rows.Scan(&engineID, &id, &gotDigest); err != nil {
			t.Fatal(err)
		}
		if gotDigest != digest {
			t.Errorf("digest of the key in %s = %q, want %q", engineID, gotDigest, digest)
		}
		if !keyIDShape.MatchString(id) {
			t.Errorf("id of the key in %s = %q, want a lowercase canonical UUID", engineID, id)
		}
		ids[id] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 {
		t.Fatalf("existing keys got %d distinct ids, want 2", len(ids))
	}

	// A new row gets an id from the database and keeps the digest it is given.
	_, newDigest := testStoredPublicKey(t)
	if _, err := pool.ExecContext(ctx, `INSERT INTO kms_keys (key_id, engine_id, algorithm, "SIZE", public_key, digest) VALUES ('new', 'engine-a', 'ECDSA', 256, 'x', :1)`, newDigest); err != nil {
		t.Fatalf("insert a key after the migration: %v", err)
	}
	var newID string
	if err := pool.QueryRowContext(ctx, `SELECT id FROM kms_keys WHERE key_id = 'new'`).Scan(&newID); err != nil || !keyIDShape.MatchString(newID) {
		t.Fatalf("id of a new key = %q, error %v", newID, err)
	}

	for name, stmt := range map[string]string{
		"a public key stored twice in an engine": `INSERT INTO kms_keys (key_id, engine_id, algorithm, "SIZE", public_key, digest) VALUES ('again', 'engine-a', 'ECDSA', 256, 'x', '` + digest + `')`,
		"a key without a digest":                 `INSERT INTO kms_keys (key_id, engine_id, algorithm, "SIZE", public_key) VALUES ('nodigest', 'engine-a', 'ECDSA', 256, 'x')`,
		"a digest that is not one":               `INSERT INTO kms_keys (key_id, engine_id, algorithm, "SIZE", public_key, digest) VALUES ('baddigest', 'engine-a', 'ECDSA', 256, 'x', 'ABC')`,
		"an id that is not a lowercase UUID":     `UPDATE kms_keys SET id = UPPER(id) WHERE key_id = 'new'`,
	} {
		if _, err := pool.ExecContext(ctx, stmt); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestOracleKMSKeyIdentityMigrationRefusesUnreadablePublicKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	pool := openEmptyMigrationSchema(t, ctx)

	if err := migrations.Apply(ctx, pool, beforeKeyIdentity(t)); err != nil {
		t.Fatal(err)
	}
	publicKey, _ := testStoredPublicKey(t)
	insertKeyRow(t, ctx, pool, "readable", "engine-a", publicKey)
	insertKeyRow(t, ctx, pool, "unreadable", "engine-a", base64.StdEncoding.EncodeToString([]byte("not a PEM public key")))

	err := migrations.Apply(ctx, pool, migrations.Plan())
	if err == nil {
		t.Fatal("the migration accepted a key whose public key cannot be read")
	}
	if !strings.Contains(err.Error(), "unreadable (engine engine-a)") {
		t.Fatalf("migration error = %v, want it to name the unreadable key", err)
	}
}
