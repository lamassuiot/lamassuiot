package migrations38to40

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/migration/catokms"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/require"
)

// TestUpgrade38To40 upgrades a 3.8.1 database to v4 with the real migrations and the real ca-to-kms-migration tool. It
// checks the KMS rows the upgrade leaves (RFC-008, docs/internal-specs/rfc-008-kms-key-identity.md), then uses the
// PKI.
//
// The 3.8.x tool registered every CA key under the CA's SKI and looked it up only by that name. A CA imported with
// its key since 3.7 is already stored under the digest of its public key, so for any CA whose SKI is not that digest
// (any OpenSSL certificate) the tool added a second row that no engine object backs.
//
// The CAs (testdata/gen.sh):
//
//	A  OpenSSL SKI (SHA-1 of the key)  imported with its key in 3.8: row and engine file named by its digest
//	B  SKI "patata"                    from before the KMS: engine file named by its SKI, no KMS row
//	C  SKI = digest                    created by Lamassu 3.8: row, file and SKI all named by its digest
//	D  OpenSSL SKI                     imported with its key on v4
//	E  SKI "patata2"                   imported with its key on v4
//	F  SKI = digest                    created by Lamassu v4
//
// Two variants: "clean", and "ghost-from-3.8-tool", where the 3.8.x tool already ran and left a ghost row for A.
// They run one after the other, because postgres.NewMigrator resets goose's process-wide registry.
//
//  1. 3.8 state, written with SQL: A, B and C with their va_role and the last CRL 3.8 published, and the key files.
//  2. Upgrade in the production order ca-to-kms-migration -> kms -> ca -> va. Right after it, the KMS holds exactly
//     A, B and C as managed objects (C2), with no ghost, and every key has its engine file and every file its key. B
//     keeps the reference its engine holds it under (its SKI), and certificates and CRL signers reference the managed
//     objects by id.
//  3. The services start. crypto_engines.migrate_keys_format only warns: no key is renamed. The 3.8 CRLs are still
//     served at /crl/<SKI> and /crl/<CA id>.
//  4. D, E and F are added on v4. Keys resolve by id, digest, PKCS#11 URI (with the id, or with the engine reference a
//     3.8 URI carries) and alias, never by an OpenSSL SKI or a bare engine reference. Running the tool again changes
//     nothing.
//  5. Each root signs two levels of subordinate CAs and a leaf. Revocations reach the CRL at the CDP of each revoked
//     certificate, signed by its issuer. /crl/<SKI> serves the CRL of A, B and C and answers 404 for D, E and F.
func TestUpgrade38To40(t *testing.T) {
	for _, v := range []variant{variantClean, variantGhost} {
		t.Run(string(v), func(t *testing.T) {
			e := newEnv(t, v)
			a, b, c := e.fx["A"], e.fx["B"], e.fx["C"]

			// Phase 1: the 3.8 state.
			e.write38State()
			require.Equal(t, map[variant]int{variantClean: 2, variantGhost: 4}[v], e.kmsRowCount(), "kms_keys rows in 3.8")
			require.Equal(t, sortedStrings(a.Digest, skiB, c.Digest), e.engineFiles(), "engine files in 3.8")

			// Phase 2: the upgrade, in the production order ca-to-kms-migration -> kms -> ca -> va.
			res := e.runTool()
			e.migrate(postgres.KMS_SCHEMA)
			e.migrate(postgres.CA_SCHEMA)
			e.migrate(postgres.VA_SCHEMA)
			require.Equal(t, map[variant]catokms.Result{
				variantClean: {Inserted: 1, Skipped: 2}, // B inserted; A found by its public key, C by its key_id
				variantGhost: {Skipped: 3},              // B and the ghost of A found by their SKI: the kms migration then removes the ghost
			}[v], res)

			// Moment 1: right after the migrations.
			m1 := e.kmsRows()
			require.Len(t, m1, 3, "keys at moment 1: A, B and C, no ghost")
			aliasesA := []string{}
			if v == variantGhost {
				aliasesA = []string{a.SKI} // the kms migration keeps the name of the removed ghost as an alias
			}
			e.requireKey(m1, a, a.Digest, aliasesA)
			e.requireKey(m1, b, skiB, []string{})
			e.requireKey(m1, c, c.Digest, []string{})
			requireDistinctUUIDs(t, m1)
			requireUniqueNames(t, m1)
			require.Equal(t, keyIDs(m1), e.engineFiles(), "every key has its file in the engine and every file its key")
			require.Equal(t, m1[a.Digest].ID, e.certKeyID("A"), "certificates reference the managed object")
			require.Equal(t, m1[b.Digest].ID, e.certKeyID("B"), "relinked by public key to the key the KMS holds")
			require.Equal(t, m1[c.Digest].ID, e.certKeyID("C"))
			e.requireCRLSigner("A", m1[a.Digest].ID, a.SKI)
			e.requireCRLSigner("B", m1[b.Digest].ID, skiB)
			e.requireCRLSigner("C", m1[c.Digest].ID, c.Digest)

			// Phase 3: the services start; migrate_keys_format is deprecated and renames nothing.
			srv := e.startServices()

			// Moment 2.
			m2 := e.kmsRows()
			require.Equal(t, m1, m2, "starting the services changes no key")
			require.Equal(t, sortedStrings(a.Digest, skiB, c.Digest), e.engineFiles(), "B keeps its engine reference")
			// The last CRL 3.8 published is still downloadable, at the URL 3.8 wrote in the CDPs (/crl/<SKI>) and at
			// the one v4 writes (/crl/<CA id>).
			for _, fx := range []fixtureCA{a, b, c} {
				bySKI := downloadCRL(t, srv, fx.SKI, fx.Cert)
				byID := downloadCRL(t, srv, e.caID[fx.Name], fx.Cert)
				require.Equal(t, e.crl38[fx.Name].Raw, bySKI.Raw, "CRL of %s published by 3.8, at /crl/<SKI>", fx.Name)
				require.Equal(t, e.crl38[fx.Name].Raw, byID.Raw, "CRL of %s published by 3.8, at /crl/<CA id>", fx.Name)
			}

			// Phase 4: CAs added on v4, before any issuance so that the counts cover the roots only.
			ctx := context.Background()
			dfx, efx := e.fx["D"], e.fx["E"]
			profile := newProfile(t, srv)
			dCA, eCA := e.importCA(srv, "D", profile), e.importCA(srv, "E", profile)
			f := e.createRootF(srv, profile)
			fCert := (*x509.Certificate)(f.Certificate.Certificate)
			fDigest, err := chelpers.PublicKeyDigest(fCert.PublicKey)
			require.NoError(t, err)
			require.Equal(t, fDigest, hex.EncodeToString(fCert.SubjectKeyId), "the SKI Lamassu writes is the digest of the key")

			m4 := e.kmsRows()
			require.Len(t, m4, 6, "keys after the v4 CAs")
			for digest, row := range m2 {
				require.Equal(t, row, m4[digest], "key %s is untouched", row.ID)
			}
			// The filesystem engine is native since N1: a key added on v4 is stored under its object id, not its digest.
			e.requireKey(m4, dfx, m4[dfx.Digest].ID, []string{})
			e.requireKey(m4, efx, m4[efx.Digest].ID, []string{})
			e.requireKey(m4, fixtureCA{Name: "F", Digest: fDigest}, m4[fDigest].ID, []string{})
			require.Equal(t, m4[dfx.Digest].ID, dCA.Certificate.KeyID)
			require.Equal(t, m4[efx.Digest].ID, eCA.Certificate.KeyID)
			require.Equal(t, m4[fDigest].ID, f.Certificate.KeyID)
			requireDistinctUUIDs(t, m4)
			requireUniqueNames(t, m4)

			// Resolution of identifiers (RFC-008 5.2, C2).
			resolve := func(identifier string) (*models.Key, error) {
				return srv.KMS.Service.GetKey(ctx, services.GetKeyInput{Identifier: identifier})
			}
			requireResolves := func(identifier, digest string) {
				t.Helper()
				key, err := resolve(identifier)
				require.NoError(t, err, "resolve %s", identifier)
				require.Equal(t, digest, key.Digest, "resolve %s", identifier)
			}
			requireNotFound := func(identifier string) {
				t.Helper()
				_, err := resolve(identifier)
				require.ErrorIs(t, err, errs.ErrKeyNotFound, "resolve %s", identifier)
			}
			for _, row := range m4 {
				requireResolves(row.ID, row.Digest)
				requireResolves(row.Digest, row.Digest)
				requireResolves(keyURI(row.ID), row.Digest)
				requireResolves(keyURI(row.KeyID), row.Digest) // the URI a 3.8 client stored
			}
			requireNotFound(skiB)            // an engine reference alone is not an identifier (D14)
			requireResolves(c.SKI, c.Digest) // a Lamassu SKI is the digest
			requireResolves(hex.EncodeToString(fCert.SubjectKeyId), fDigest)
			if v == variantGhost {
				requireResolves(a.SKI, a.Digest) // the alias the kms migration kept from the ghost
			} else {
				requireNotFound(a.SKI)
			}
			requireNotFound(dfx.SKI) // an SKI is not an identifier
			requireNotFound(skiE)

			// Running the tool again changes nothing.
			require.Equal(t, catokms.Result{}, e.runTool(), "on a migrated database the tool does nothing")
			require.Equal(t, m4, e.kmsRows())

			// Phase 5: every root issues through two levels of subordinate CAs, and revocations reach CRLs signed by
			// the right key.
			for _, name := range []string{"A", "B", "C", "D", "E", "F"} {
				t.Run("battery "+name, func(t *testing.T) { e.issuanceBattery(t, srv, name, profile) })
			}
			m5 := e.kmsRows()
			require.Len(t, m5, 18, "keys: 6 roots and 12 subordinate keys")
			for digest, row := range m4 {
				require.Equal(t, row, m5[digest], "key %s is untouched by the issuance", row.ID)
			}
			// Keys from 3.8 keep their digest as engine reference (B its SKI); keys added on v4 are stored under their
			// object id, as the filesystem engine is native since N1.
			for digest, row := range m5 {
				if _, from38 := m2[digest]; !from38 {
					require.Equal(t, row.ID, row.KeyID, "the crypto engine holds key %s under its id", row.ID)
				} else if row.Digest != b.Digest {
					require.Equal(t, row.Digest, row.KeyID, "the crypto engine holds key %s under its digest", row.ID)
				}
			}
			requireUniqueNames(t, m5)
			require.Equal(t, catokms.Result{}, e.runTool(), "on a migrated database the tool does nothing")
		})
	}
}
