package migrations38to40

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/require"
)

// kmsRow is a key as the KMS shows it since C2: a row of kms.kms_keys_view. KeyID is the engine's reference to the key
// (engine_key_id), empty for a key with its public key only.
type kmsRow struct {
	ID, PublicKeyID, KeyID, EngineID, Digest, Name string
	Aliases                                        []string
	HasPrivateKey                                  bool
}

// kmsRows reads every key, keyed by digest. A digest held twice in the engine would be lost here, which the unique
// (digest, engine_id) index already forbids; the row count asserted beside it would show it anyway.
func (e *env) kmsRows() map[string]kmsRow {
	e.t.Helper()
	var raw []struct {
		ID, PublicKeyID, KeyID, EngineID, Digest, Name, Aliases string
		HasPrivateKey                                           bool
	}
	require.NoError(e.t, e.db[postgres.KMS_SCHEMA].Raw(`SELECT id, public_key_id, COALESCE(engine_key_id, '') AS key_id,
		COALESCE(engine_id, '') AS engine_id, digest, COALESCE(name, '') AS name, aliases::text AS aliases, has_private_key
		FROM kms_keys_view`).Scan(&raw).Error)
	rows := map[string]kmsRow{}
	for _, r := range raw {
		require.NotEmpty(e.t, r.Digest, "key %s has no digest", r.ID)
		row := kmsRow{ID: r.ID, PublicKeyID: r.PublicKeyID, KeyID: r.KeyID, EngineID: r.EngineID, Digest: r.Digest,
			Name: r.Name, HasPrivateKey: r.HasPrivateKey}
		require.NoError(e.t, json.Unmarshal([]byte(r.Aliases), &row.Aliases))
		rows[r.Digest] = row
	}
	require.Len(e.t, rows, len(raw), "two rows share a digest")
	return rows
}

// requireKey checks the row of a fixture's key: its reference in the engine, its engine, its private key and its aliases.
func (e *env) requireKey(rows map[string]kmsRow, fx fixtureCA, keyID string, aliases []string) {
	e.t.Helper()
	row, ok := rows[fx.Digest]
	require.True(e.t, ok, "no key for %s (%s)", fx.Name, fx.Digest)
	require.Equal(e.t, keyID, row.KeyID, "engine reference of %s", fx.Name)
	require.Equal(e.t, engineID, row.EngineID, "engine of %s", fx.Name)
	require.True(e.t, row.HasPrivateKey, "has_private_key of %s", fx.Name)
	require.ElementsMatch(e.t, aliases, row.Aliases, "aliases of %s", fx.Name)
}

var uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func requireDistinctUUIDs(t *testing.T, rows map[string]kmsRow) {
	t.Helper()
	seen := map[string]bool{}
	for _, row := range rows {
		require.Regexp(t, uuidShape, row.ID, "id of key %s", row.KeyID)
		require.False(t, seen[row.ID], "id %s used twice", row.ID)
		seen[row.ID] = true
	}
}

// requireUniqueNames checks that no two keys share a name (KMIP 2.1 §4.32, C2).
func requireUniqueNames(t *testing.T, rows map[string]kmsRow) {
	t.Helper()
	seen := map[string]bool{}
	for _, row := range rows {
		if row.Name == "" {
			continue
		}
		require.False(t, seen[row.Name], "name %q used twice", row.Name)
		seen[row.Name] = true
	}
}

// keyIDs is the sorted list of the engine names of the rows.
func keyIDs(rows map[string]kmsRow) []string {
	ids := []string{}
	for _, row := range rows {
		ids = append(ids, row.KeyID)
	}
	return sortedStrings(ids...)
}

// certKeyID is the key ca.certificates records for the certificate of a fixture's CA: the id of its managed object.
func (e *env) certKeyID(name string) string {
	e.t.Helper()
	var keyID sql.NullString
	require.NoError(e.t, e.db[postgres.CA_SCHEMA].Raw(`SELECT c.key_id FROM certificates c
		JOIN ca_certificates a ON a.serial_number = c.serial_number WHERE a.id = ?`, e.caID[name]).Row().Scan(&keyID))
	return keyID.String
}

// certKeyIDBySerial is the key ca.certificates records for a certificate, also when its CA was deleted.
func (e *env) certKeyIDBySerial(serial string) string {
	e.t.Helper()
	var keyID sql.NullString
	require.NoError(e.t, e.db[postgres.CA_SCHEMA].Raw(`SELECT key_id FROM certificates WHERE serial_number = ?`, serial).Row().Scan(&keyID))
	return keyID.String
}

// requireCRLSigner checks the CRL settings the va migrations made for a fixture's CA: the signer key is the id of its
// managed object (C2).
func (e *env) requireCRLSigner(name, signerKeyID, legacySKI string) {
	e.t.Helper()
	var s struct {
		SignerKeyID, LegacySKI, Status sql.NullString
	}
	require.NoError(e.t, e.db[postgres.VA_SCHEMA].Raw(`SELECT signer_key_id, legacy_ski, status FROM crl_settings
		WHERE ca_id = ?`, e.caID[name]).Row().Scan(&s.SignerKeyID, &s.LegacySKI, &s.Status))
	require.Equal(e.t, "ACTIVE", s.Status.String, "CRL settings status of %s", name)
	require.Equal(e.t, signerKeyID, s.SignerKeyID.String, "CRL signer key of %s", name)
	require.Equal(e.t, legacySKI, s.LegacySKI.String, "legacy SKI of %s", name)
}
