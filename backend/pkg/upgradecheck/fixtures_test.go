package upgradecheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	lconfig "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/config"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// fixture writes 3.8 rows into the ca, kms and va schemas of a runV38DB database.
type fixture struct {
	t   *testing.T
	cfg *lconfig.PostgresPSEConfig
	env *Env
	db  *gorm.DB
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	cfg := runV38DB(t)
	env := NewEnv(testLogger, *cfg)
	db, err := env.Schema("va")
	require.NoError(t, err)
	return &fixture{t: t, cfg: cfg, env: env, db: db}
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	require.NoError(f.t, f.db.Exec(sql, args...).Error)
}

// cert inserts a self-signed CA certificate with a fresh key and returns its SKI (hex). With an engine id the key is
// also registered in the KMS, named after the SHA-256 of its SubjectPublicKeyInfo, as the v4 CA migrations expect.
func (f *fixture) cert(serial, engineID string) string {
	f.t.Helper()
	return f.certCN(serial, serial, engineID)
}

// certCN is cert with the subject common name cn.
func (f *fixture) certCN(serial, cn, engineID string) string {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	skiBytes := make([]byte, 20)
	_, err = rand.Read(skiBytes)
	require.NoError(f.t, err)
	sn, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(f.t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          skiBytes,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(f.t, err)
	certB64 := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	ski := hex.EncodeToString(skiBytes)

	f.rawCert(serial, ski, engineID, certB64)
	if engineID != "" {
		spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		require.NoError(f.t, err)
		digest := sha256.Sum256(spki)
		pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
		f.exec(`INSERT INTO kms.kms_keys (key_id, engine_id, name, algorithm, size, public_key, has_private_key, creation_ts)
			VALUES (?, ?, ?, 'ECDSA', 256, ?, true, now())`, hex.EncodeToString(digest[:]), engineID, serial, pub)
	}
	return ski
}

// rawCert inserts a certificate row as is, e.g. one whose certificate column does not decode.
func (f *fixture) rawCert(serial, ski, engineID, certificate string) {
	f.t.Helper()
	// Every column ca-to-kms-migration reads is set, as 3.8 sets it.
	f.exec(`INSERT INTO ca.certificates (serial_number, certificate, subject_key_id, engine_id, type, status, is_ca,
			subject_common_name, subject_organization, subject_organization_unit, subject_country, subject_state, subject_locality,
			issuer_meta_serial_number, issuer_meta_id, issuer_meta_level, key_meta_type, key_meta_bits, key_meta_strength,
			revocation_timestamp, revocation_reason, valid_from, valid_to, metadata)
		VALUES (?, ?, ?, ?, 'MANAGED', 'ACTIVE', true, ?, '', '', '', '', '', ?, ?, 0, 'ECDSA', 256, 'HIGH',
			'0001-01-01', 'Unspecified', now() - interval '1 hour', now() + interval '1 day', '{}')`,
		serial, certificate, ski, engineID, serial, serial, serial)
}

// rawCertLike inserts a copy of the certificate row of another serial: two CAs on the same key.
func (f *fixture) rawCertLike(serial, from string) {
	f.t.Helper()
	f.exec(`INSERT INTO ca.certificates (serial_number, certificate, subject_key_id, engine_id, type, status, is_ca,
			subject_common_name, subject_organization, subject_organization_unit, subject_country, subject_state, subject_locality,
			issuer_meta_serial_number, issuer_meta_id, issuer_meta_level, key_meta_type, key_meta_bits, key_meta_strength,
			revocation_timestamp, revocation_reason, valid_from, valid_to, metadata)
		SELECT ?, certificate, subject_key_id, engine_id, type, status, is_ca, ?, subject_organization, subject_organization_unit,
			subject_country, subject_state, subject_locality, ?, ?, issuer_meta_level, key_meta_type, key_meta_bits,
			key_meta_strength, revocation_timestamp, revocation_reason, valid_from, valid_to, metadata
		FROM ca.certificates WHERE serial_number = ?`, serial, serial, serial, serial, from)
}

// kmsKey inserts a kms_keys row of 3.8 as is: its public key is the one of pub, or the text given.
func (f *fixture) kmsKey(keyID, engineID, name, algorithm string, size int, publicKey string, aliases ...string) {
	f.t.Helper()
	if aliases == nil {
		aliases = []string{}
	}
	encoded, err := json.Marshal(aliases)
	require.NoError(f.t, err)
	f.exec(`INSERT INTO kms.kms_keys (key_id, engine_id, name, algorithm, size, public_key, has_private_key, creation_ts, aliases)
		VALUES (?, ?, ?, ?, ?, ?, true, now(), ?::jsonb)`, keyID, engineID, name, algorithm, size, publicKey, string(encoded))
}

// newPublicKey returns a fresh ECDSA P-256 public key as the KMS stores it.
func (f *fixture) newPublicKey() string {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(f.t, err)
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
}

func (f *fixture) ca(id, serial, creation string) {
	f.t.Helper()
	f.exec(`INSERT INTO ca.ca_certificates (id, serial_number, creation_ts, level, metadata) VALUES (?, ?, ?, 0, '{}')`,
		id, serial, creation)
}

func (f *fixture) role(caSKI, signerSKI string) {
	f.t.Helper()
	f.exec(`INSERT INTO va.va_role (ca_ski, crl_subject_key_id_signer, crl_validity, crl_refresh_interval,
			crl_regenerate_on_revoke, latest_crl_version, latest_crl_valid_from, latest_crl_valid_until)
		VALUES (?, ?, '168h0m0s', '166h0m0s', true, 3, now(), now() + interval '7 days')`, caSKI, signerSKI)
}

// problemsByCheck runs the checks and keys their problems by check name. It fails the test if a check errors.
func problemsByCheck(t *testing.T, results []Result) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, r := range results {
		require.NoError(t, r.Err, "check %s", r.Check.Name)
		if len(r.Problems) > 0 {
			out[r.Check.Name] = r.Problems
		}
	}
	return out
}
