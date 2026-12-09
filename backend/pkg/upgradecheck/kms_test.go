package upgradecheck

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/migration/catokms"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	kmsPublicKeys    = "kms public keys"
	kmsEngineIDs     = "kms engine ids"
	kmsSharedAliases = "kms shared aliases"
	kmsSharedNames   = "kms shared names"
	kmsRenamedKeys   = "kms renamed keys"
	kmsPKCS11Aliases = "kms pkcs11 aliases"
)

// kmsScenario is a 3.8 installation, the problems and warnings the KMS checks report on it, and what the error of the
// v4 migrations contains: the keys are named by engine and key_id, since their id does not exist before the upgrade.
// No abort means the migrations complete.
type kmsScenario struct {
	name  string
	setup func(f *fixture) (problems map[string][]string, abort []string)
}

var kmsScenarios = []kmsScenario{
	{"clean", func(f *fixture) (map[string][]string, []string) {
		f.cert("c-a", "fs")
		f.ca("ca-a", "c-a", "2020-01-01")
		return map[string][]string{}, nil
	}},
	{"K1 public key that does not decode", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-bad", "fs", "bad", "ECDSA", 256, "bm90IGEga2V5")
		return map[string][]string{kmsPublicKeys: {"key (engine fs, key k-bad): the public key is not PEM: fix or remove the key before upgrading"}},
			[]string{"k-bad (engine fs)"}
	}},
	{"K1 public key that disagrees with its row", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-rsa", "fs", "mislabeled", "RSA", 2048, f.newPublicKey())
		return map[string][]string{kmsPublicKeys: {"key (engine fs, key k-rsa): the public key is ECDSA 256, the row says RSA 2048: fix or remove the key before upgrading"}},
			[]string{"(engine fs, key k-rsa)", "the public key is ECDSA 256, the row says RSA 2048"}
	}},
	{"K2 key without engine", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-orphan", "", "orphan", "ECDSA", 256, f.newPublicKey())
		return map[string][]string{kmsEngineIDs: {"key k-orphan has no engine: set the engine that holds it, or remove the key, before upgrading"}},
			[]string{"1 row(s) have no engine_id"} // the composite key migration of 4.0 stops first
	}},
	{"K3 alias on two keys", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-1", "fs", "one", "ECDSA", 256, f.newPublicKey(), "shared")
		f.kmsKey("k-2", "fs", "two", "ECDSA", 256, f.newPublicKey(), "shared")
		return map[string][]string{kmsSharedAliases: {`alias "shared" is shared by keys (engine fs, key k-1), (engine fs, key k-2): give each key its own alias before upgrading`}},
			[]string{`alias "shared" is shared by keys`, "(engine fs, key k-1)", "(engine fs, key k-2)"}
	}},
	{"K3 aliases that are not an array (object)", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-odd", "fs", "odd", "ECDSA", 256, f.newPublicKey())
		f.exec(`UPDATE kms.kms_keys SET aliases = '{"a":"b"}'::jsonb WHERE key_id = 'k-odd'`)
		return map[string][]string{kmsSharedAliases: {"key (engine fs, key k-odd): its aliases are not a JSON array of strings: fix them before upgrading"}},
			[]string{"(engine fs, key k-odd): aliases are not a JSON array of strings"}
	}},
	{"K3 aliases that are not strings", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-num", "fs", "num", "ECDSA", 256, f.newPublicKey())
		f.exec(`UPDATE kms.kms_keys SET aliases = '[1,2]'::jsonb WHERE key_id = 'k-num'`)
		return map[string][]string{kmsSharedAliases: {"key (engine fs, key k-num): its aliases are not a JSON array of strings: fix them before upgrading"}},
			[]string{"(engine fs, key k-num): aliases are not a JSON array of strings"}
	}},
	{"K4 name two people chose", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-1", "fs", "payments", "ECDSA", 256, f.newPublicKey())
		f.kmsKey("k-2", "fs", "payments", "ECDSA", 256, f.newPublicKey())
		return map[string][]string{kmsSharedNames: {`key name "payments" is shared by keys (engine fs, key k-1), (engine fs, key k-2): key names are unique, rename them before upgrading`}},
			[]string{`key name "payments" is shared by keys`, "(engine fs, key k-1)", "(engine fs, key k-2)"}
	}},
	{"generated names are renamed, not refused", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-old", "fs", "Key For CA CN=X", "ECDSA", 256, f.newPublicKey())
		f.kmsKey("k-new", "fs", "Key For CA CN=X", "ECDSA", 256, f.newPublicKey())
		return map[string][]string{kmsRenamedKeys: {`key name "Key For CA CN=X" is shared: key (engine fs, key k-old) keeps it; keys (engine fs, key k-new) are renamed "Key For CA CN=X · " followed by the first 8 characters of their id`}}, nil
	}},
	{"generated names created at the same time", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-a", "fs", "Key For CA CN=T", "ECDSA", 256, f.newPublicKey())
		f.kmsKey("k-b", "fs", "Key For CA CN=T", "ECDSA", 256, f.newPublicKey())
		f.exec(`UPDATE kms.kms_keys SET creation_ts = '2025-01-01T00:00:00Z' WHERE key_id IN ('k-a', 'k-b')`)
		return map[string][]string{kmsRenamedKeys: {`key name "Key For CA CN=T" is shared by keys (engine fs, key k-a), (engine fs, key k-b), created at the same time: one keeps it, chosen by the id the upgrade gives it; the others are renamed "Key For CA CN=T · " followed by the first 8 characters of their id`}}, nil
	}},
	{"a person-set name keeps it over a generated one", func(f *fixture) (map[string][]string, []string) {
		f.cert("root", "fs") // the 3.8 tool named the key of CA "root" after its CN
		f.ca("ca-root", "root", "2020-01-01")
		f.kmsKey("k-person", "fs", "root", "ECDSA", 256, f.newPublicKey())
		return map[string][]string{kmsRenamedKeys: {`key name "root" is shared: key (engine fs, key k-person) keeps it; keys ` + f.kmsKeyOf("root") + ` are renamed "root · " followed by the first 8 characters of their id`}}, nil
	}},
	{"W1 pkcs11 alias", func(f *fixture) (map[string][]string, []string) {
		f.kmsKey("k-1", "fs", "one", "ECDSA", 256, f.newPublicKey(), "pkcs11:token-id=fs;id=k-1;type=private")
		return map[string][]string{kmsPKCS11Aliases: {`alias "pkcs11:token-id=fs;id=k-1;type=private" of key (engine fs, key k-1) has the shape of a pkcs11 URI: the upgrade removes it`}}, nil
	}},
	{"CA keys the tool registers are generated names", func(f *fixture) (map[string][]string, []string) {
		// two CAs named alike whose keys the KMS does not hold: ca-to-kms-migration registers both as "Key For CA CN=… (imported)"
		for _, serial := range []string{"c-1", "c-2"} {
			f.certCN(serial, "Same", "")
			f.exec(`UPDATE ca.certificates SET engine_id = 'fs' WHERE serial_number = ?`, serial)
			f.ca("ca-"+serial, serial, "2020-01-01")
		}
		problems := runKMSChecks(f.t, f)
		require.Contains(f.t, problems, kmsRenamedKeys)
		require.NotContains(f.t, problems, kmsSharedNames)
		return problems, nil
	}},
}

// kmsKeyOf names the key the fixture registered for the certificate of that serial.
func (f *fixture) kmsKeyOf(serial string) string {
	f.t.Helper()
	var keyID string
	var engineID string
	row := f.db.Raw(`SELECT k.key_id, k.engine_id FROM kms.kms_keys k WHERE k.name = ?`, serial).Row()
	require.NoError(f.t, row.Scan(&keyID, &engineID))
	return "(engine " + engineID + ", key " + keyID + ")"
}

// runCAToKMS runs ca-to-kms-migration on the fixture's database, as the upgrade does before the migrations.
func runCAToKMS(t *testing.T, f *fixture) {
	t.Helper()
	_, err := catokms.MigrateWithConfig(context.Background(), testLogger, kmsConfig(t, f.cfg).Storage, false)
	require.NoError(t, err)
}

func runKMSChecks(t *testing.T, f *fixture) map[string][]string {
	t.Helper()
	return problemsByCheck(t, RunChecks(context.Background(), f.env, KMSChecks()))
}

func TestKMSChecksCoverTheKMSMigration(t *testing.T) {
	names, warnings := []string{}, []string{}
	for _, c := range KMSChecks() {
		names = append(names, c.Name)
		require.Equal(t, []string{"kms/20261201100000_managed_objects"}, c.Covers, c.Name)
		if c.Warning {
			warnings = append(warnings, c.Name)
		}
	}
	require.Equal(t, []string{kmsPublicKeys, kmsEngineIDs, kmsSharedAliases, kmsSharedNames, kmsRenamedKeys, kmsPKCS11Aliases}, names)
	require.Equal(t, []string{kmsRenamedKeys, kmsPKCS11Aliases}, warnings)
}

// TestKMSParityWithMigrations proves that the KMS checks and the migrations agree: a problem names what the migrations
// abort on, warnings never stop them, and an installation without problems upgrades.
func TestKMSParityWithMigrations(t *testing.T) {
	for _, sc := range kmsScenarios {
		t.Run(sc.name, func(t *testing.T) {
			f := newFixture(t)
			want, abort := sc.setup(f)
			require.Equal(t, want, runKMSChecks(t, f))

			blocking := 0
			for _, c := range KMSChecks() {
				if !c.Warning {
					blocking += len(want[c.Name])
				}
			}
			// the upgrade order: ca-to-kms-migration, then the migrations
			runCAToKMS(t, f)
			err := migrateV4(t, f.cfg)
			if len(abort) == 0 {
				require.Zero(t, blocking, "a scenario with problems must name what the migrations abort on")
				require.NoError(t, err)
				return
			}
			require.Equal(t, 1, blocking, "a parity scenario has a single problem: the migrations stop at the first")
			require.Error(t, err)
			for _, fragment := range abort {
				require.ErrorContains(t, err, fragment)
			}
		})
	}
}

// The six KMS checks share one read of the keys: the 3.8 database can hold any number of certificates.
func TestKMSChecksReadTheKeysOnce(t *testing.T) {
	f := newFixture(t)
	f.cert("c-a", "fs")
	f.ca("ca-a", "c-a", "2020-01-01")

	reads := 0
	original := loadKeysReachingC2
	loadKeysReachingC2 = func(db *gorm.DB) ([]kmsKey, error) {
		reads++
		return original(db)
	}
	t.Cleanup(func() { loadKeysReachingC2 = original })

	require.Empty(t, runKMSChecks(t, f))
	require.Equal(t, 1, reads)
}
