package kms

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	mhelper "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/migrations/helpers"
	"github.com/pressly/goose/v3"
)

// Register20261201100000ManagedObjects registers the C2 migration of the kms schema (KMIP managed objects).
func Register20261201100000ManagedObjects() {
	goose.AddMigrationContext(upManagedObjects, downManagedObjects)
}

// legacyKey is a kms_keys row as the key identity migration (PR #886) left it.
type legacyKey struct {
	keyID, engineID, id, digest, name, algorithm, publicKey string
	size                                                    int
	hasPrivateKey                                           bool
	aliases                                                 []string
	created                                                 time.Time
}

func (k legacyKey) String() string {
	return fmt.Sprintf("%s (engine %s, key %s)", k.id, k.engineID, k.keyID)
}

// upManagedObjects checks the rows (K1–K4 of the upgrade check), renames the generated names that collide, creates
// the managed object tables, the view and kms.convert_pending_keys(), and converts every row. kms_keys stays: the ca
// and va migrations, and ca-to-kms-migration, still write or reference it during the upgrade (C2 design, "Migration").
func upManagedObjects(ctx context.Context, tx *sql.Tx) error {
	keys, err := loadLegacyKeys(ctx, tx)
	if err != nil {
		return err
	}
	if err := checkLegacyKeys(keys); err != nil {
		return err
	}
	certificateNames, err := certificateNamesByDigest(ctx, tx, sharedNames(keys))
	if err != nil {
		return err
	}
	if err := disambiguateNames(ctx, tx, keys, certificateNames); err != nil {
		return err
	}

	for _, stmt := range []string{createManagedObjects, createKMSKeysView, createConvertPendingKeys} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("create the managed object tables: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `SELECT kms.convert_pending_keys()`); err != nil {
		return fmt.Errorf("convert the keys: %w", err)
	}
	// Only the users that migrate ca and va are granted EXECUTE (goose-lamassu README, cross-schema privileges).
	if _, err := tx.ExecContext(ctx, `REVOKE EXECUTE ON FUNCTION kms.convert_pending_keys() FROM PUBLIC`); err != nil {
		return fmt.Errorf("restrict kms.convert_pending_keys: %w", err)
	}
	return nil
}

// downManagedObjects removes what upManagedObjects created. kms_keys is untouched, except for the names it renamed.
func downManagedObjects(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		DROP VIEW IF EXISTS kms_keys_view;
		DROP FUNCTION IF EXISTS kms.convert_pending_keys();
		DROP TABLE IF EXISTS legacy_key_ids, object_links, object_attributes, public_keys, managed_objects;`)
	return err
}

func loadLegacyKeys(ctx context.Context, tx *sql.Tx) ([]legacyKey, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT key_id, engine_id, id, digest, COALESCE(name, ''), algorithm, size, public_key,
		       COALESCE(has_private_key, true), COALESCE(aliases, '[]'::jsonb)::text, creation_ts
		FROM kms_keys ORDER BY engine_id, key_id`)
	if err != nil {
		return nil, fmt.Errorf("read kms_keys: %w", err)
	}
	defer rows.Close()

	var keys []legacyKey
	for rows.Next() {
		var k legacyKey
		var aliases string
		var created sql.NullTime
		if err := rows.Scan(&k.keyID, &k.engineID, &k.id, &k.digest, &k.name, &k.algorithm, &k.size, &k.publicKey,
			&k.hasPrivateKey, &aliases, &created); err != nil {
			return nil, fmt.Errorf("read kms_keys: %w", err)
		}
		if err := json.Unmarshal([]byte(aliases), &k.aliases); err != nil {
			return nil, fmt.Errorf("key %s: aliases are not a JSON array of strings: %w", k, err)
		}
		k.created = created.Time
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// checkLegacyKeys applies the guards K1 (public key), K2 (engine) and K3 (aliases); K4 runs with the names.
func checkLegacyKeys(keys []legacyKey) error {
	aliasOwners := map[string][]string{}
	for _, k := range keys {
		if strings.TrimSpace(k.engineID) == "" {
			return fmt.Errorf("key %s has no engine: fix it before migrating (upgrade check K2)", k)
		}
		if err := checkPublicKey(k); err != nil {
			return fmt.Errorf("key %s: %w: fix or remove the key before migrating (upgrade check K1)", k, err)
		}
		for _, a := range k.aliases {
			if strings.HasPrefix(a, "pkcs11:") || slices.Contains(aliasOwners[a], k.String()) {
				continue // dropped by the conversion, or listed twice on this key
			}
			aliasOwners[a] = append(aliasOwners[a], k.String())
		}
	}
	for _, alias := range slices.Sorted(maps.Keys(aliasOwners)) {
		if owners := aliasOwners[alias]; len(owners) > 1 {
			return fmt.Errorf("alias %q is shared by keys %s: give each key its own alias before migrating (upgrade check K3)",
				alias, strings.Join(owners, ", "))
		}
	}
	return nil
}

func checkPublicKey(k legacyKey) error {
	pub, err := parseStoredPublicKey(k.publicKey)
	if err != nil {
		return err
	}
	switch p := pub.(type) {
	case *rsa.PublicKey:
		if k.algorithm != "RSA" || p.N.BitLen() != k.size {
			return fmt.Errorf("the public key is RSA %d, the row says %s %d", p.N.BitLen(), k.algorithm, k.size)
		}
	case *ecdsa.PublicKey:
		if k.algorithm != "ECDSA" || p.Params().BitSize != k.size {
			return fmt.Errorf("the public key is ECDSA %d, the row says %s %d", p.Params().BitSize, k.algorithm, k.size)
		}
	default:
		return fmt.Errorf("the public key is a %T, not RSA or ECDSA", pub)
	}
	return nil
}

// parseStoredPublicKey decodes a public key as the KMS stores it: base64 of its PEM encoding.
func parseStoredPublicKey(stored string) (any, error) {
	der, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		return nil, errors.New("the public key is not base64")
	}
	block, _ := pem.Decode(der)
	if block == nil {
		return nil, errors.New("the public key is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the public key does not decode: %w", err)
	}
	return pub, nil
}

// sharedNames returns the names that several keys have: the only ones the name rules have to classify.
func sharedNames(keys []legacyKey) []string {
	count := map[string]int{}
	for _, k := range keys {
		if k.name != "" {
			count[k.name]++
		}
	}
	names := []string{}
	for name, n := range count {
		if n > 1 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// certificateNamesByDigest maps the digest of each certificate's public key to its subject CN and serial number, so a
// key named after one of them (as the 3.8 ca-to-kms-migration and ca/20261030120000 named them) counts as generated.
// Only the certificates whose CN or serial is one of names are read (any number of device certificates can be stored),
// and none when no name is shared.
func certificateNamesByDigest(ctx context.Context, tx *sql.Tx, names []string) (map[string]map[string]bool, error) {
	result := map[string]map[string]bool{}
	if len(names) == 0 {
		return result, nil
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('ca.certificates') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, fmt.Errorf("look for ca.certificates: %w", err)
	}
	if !exists {
		return result, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT serial_number, COALESCE(subject_common_name, ''), COALESCE(certificate, '')
		FROM ca.certificates WHERE subject_common_name = ANY($1) OR serial_number = ANY($1)`, names)
	if err != nil {
		if strings.Contains(err.Error(), "permission denied") {
			return nil, fmt.Errorf("the kms migration needs USAGE on schema ca and SELECT on ca.certificates to recognize the key names Lamassu generated: %w", err)
		}
		return nil, fmt.Errorf("read ca.certificates: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var serial, cn, certificate string
		if err := rows.Scan(&serial, &cn, &certificate); err != nil {
			return nil, fmt.Errorf("read ca.certificates: %w", err)
		}
		cert, err := mhelper.DecodeCertificate(certificate)
		if err != nil {
			continue // a certificate that does not decode names no key
		}
		digest, err := chelpers.PublicKeyDigest(cert.PublicKey)
		if err != nil {
			continue
		}
		if result[digest] == nil {
			result[digest] = map[string]bool{}
		}
		result[digest][serial] = true
		if cn != "" {
			result[digest][cn] = true
		}
	}
	return result, rows.Err()
}

// disambiguateNames applies the C2 name rules to the existing rows: names are unique; within a group of keys sharing a
// name, a person-set name keeps it and generated ones get a suffix (the oldest generated one keeps the name when no
// person set it); two or more person-set names in a group abort the migration (K4).
func disambiguateNames(ctx context.Context, tx *sql.Tx, keys []legacyKey, certificateNames map[string]map[string]bool) error {
	generated := func(k legacyKey) bool {
		return chelpers.IsGeneratedKeyName(k.name) || !k.hasPrivateKey || certificateNames[k.digest][k.name]
	}

	groups := map[string][]legacyKey{}
	taken := map[string]bool{}
	for _, k := range keys {
		if k.name == "" {
			continue // no name: NULL
		}
		groups[k.name] = append(groups[k.name], k)
		taken[k.name] = true
	}

	for _, name := range slices.Sorted(maps.Keys(groups)) {
		group := groups[name]
		if len(group) < 2 {
			continue
		}
		var people, machine []legacyKey
		for _, k := range group {
			if generated(k) {
				machine = append(machine, k)
			} else {
				people = append(people, k)
			}
		}
		if len(people) > 1 {
			owners := make([]string, len(people))
			for i, k := range people {
				owners[i] = k.String()
			}
			return fmt.Errorf("key name %q is shared by keys %s: key names are unique, rename them before migrating (upgrade check K4)",
				name, strings.Join(owners, ", "))
		}
		sort.SliceStable(machine, func(i, j int) bool {
			if !machine[i].created.Equal(machine[j].created) {
				return machine[i].created.Before(machine[j].created)
			}
			return machine[i].id < machine[j].id
		})
		if len(people) == 0 {
			machine = machine[1:] // the oldest generated key keeps the name
		}
		for _, k := range machine {
			renamed := chelpers.SuffixKeyName(name, k.id)
			if taken[renamed] {
				renamed = name + " · " + k.id
			}
			taken[renamed] = true
			if _, err := tx.ExecContext(ctx, `UPDATE kms_keys SET name = $1 WHERE key_id = $2 AND engine_id = $3`,
				renamed, k.keyID, k.engineID); err != nil {
				return fmt.Errorf("rename key %s: %w", k, err)
			}
		}
	}
	return nil
}

const createManagedObjects = `
CREATE TABLE managed_objects (
	id text PRIMARY KEY CONSTRAINT managed_objects_id_format
		CHECK (id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
	object_type text NOT NULL,
	engine_id text,
	engine_key_id text,
	state text NOT NULL,
	cryptographic_algorithm text NOT NULL,
	cryptographic_length integer NOT NULL,
	cryptographic_usage_mask integer NOT NULL,
	name text CONSTRAINT managed_objects_name_key UNIQUE,
	digest text,
	sensitive boolean NOT NULL,
	extractable boolean NOT NULL,
	never_extractable boolean NOT NULL,
	always_sensitive boolean NOT NULL,
	initial_date timestamptz,
	activation_date timestamptz,
	deactivation_date timestamptz,
	destroy_date timestamptz,
	compromise_occurrence_date timestamptz,
	compromise_date timestamptz,
	last_change_date timestamptz,
	original_creation_date timestamptz,
	revocation_reason jsonb,
	usage_limits jsonb,
	metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
	CONSTRAINT managed_objects_engine_pair CHECK ((engine_id IS NULL) = (engine_key_id IS NULL)),
	CONSTRAINT managed_objects_engine_key UNIQUE (engine_id, engine_key_id)
);
CREATE UNIQUE INDEX managed_objects_digest_engine_idx ON managed_objects (digest, engine_id) WHERE engine_id IS NOT NULL;
CREATE INDEX managed_objects_digest_idx ON managed_objects (digest);

CREATE TABLE public_keys (
	object_id text PRIMARY KEY REFERENCES managed_objects (id) ON DELETE CASCADE,
	key_format_type text NOT NULL,
	key_value text NOT NULL
);

CREATE TABLE object_attributes (
	object_id text NOT NULL REFERENCES managed_objects (id) ON DELETE CASCADE,
	attribute_name text NOT NULL,
	attribute_index integer NOT NULL,
	vendor_identification text NOT NULL DEFAULT '',
	attribute_value jsonb NOT NULL,
	PRIMARY KEY (object_id, attribute_name, attribute_index)
);
CREATE INDEX object_attributes_value_idx ON object_attributes (attribute_name, (attribute_value->>'value'));

CREATE TABLE object_links (
	object_id text NOT NULL REFERENCES managed_objects (id) ON DELETE CASCADE,
	link_type text NOT NULL,
	linked_object_id text NOT NULL REFERENCES managed_objects (id) ON DELETE CASCADE,
	PRIMARY KEY (object_id, link_type, linked_object_id)
);
-- A key pair is one private and one public object: each has at most one link of each kind, so concurrent writers
-- (two imports completing the same public key) cannot give a key two halves.
CREATE UNIQUE INDEX object_links_one_private_idx ON object_links (object_id) WHERE link_type = 'PrivateKeyLink';
CREATE UNIQUE INDEX object_links_one_public_idx ON object_links (object_id) WHERE link_type = 'PublicKeyLink';

-- One entry per converted kms_keys row. It outlives the object: a deleted key keeps its entry, without object, so that
-- kms.convert_pending_keys() never converts the frozen row again and the next release can tell converted rows apart.
CREATE TABLE legacy_key_ids (
	engine_id text NOT NULL,
	key_id text NOT NULL,
	object_id text REFERENCES managed_objects (id) ON DELETE SET NULL,
	PRIMARY KEY (engine_id, key_id)
);
CREATE INDEX legacy_key_ids_object_idx ON legacy_key_ids (object_id);`

// createKMSKeysView keeps today's shape of a key for REST and authz: one row per private object (with its linked
// public object) and per public object that has no private one.
const createKMSKeysView = `
CREATE VIEW kms_keys_view AS
SELECT o.id,
       COALESCE(pl.linked_object_id, o.id) AS public_key_id,
       COALESCE(o.engine_id, lk.engine_id) AS engine_id,
       o.engine_key_id,
       o.digest,
       o.object_type = 'PrivateKey' AS has_private_key,
       o.name,
       o.metadata,
       o.object_type,
       o.state,
       o.cryptographic_usage_mask,
       o.cryptographic_algorithm AS algorithm,
       o.cryptographic_length AS size,
       pk.key_value AS public_key,
       o.initial_date AS creation_ts,
       COALESCE((SELECT jsonb_agg(a.attribute_value->>'value' ORDER BY a.attribute_index) FROM object_attributes a
                 WHERE a.object_id = o.id AND a.attribute_name = 'Alternative Name'), '[]'::jsonb) AS aliases,
       COALESCE((SELECT jsonb_agg(a.attribute_value #>> '{}' ORDER BY a.attribute_index) FROM object_attributes a
                 WHERE a.object_id = o.id AND a.attribute_name = 'Object Group'), '[]'::jsonb) AS tags
FROM managed_objects o
LEFT JOIN object_links pl ON pl.object_id = o.id AND pl.link_type = 'PublicKeyLink'
LEFT JOIN public_keys pk ON pk.object_id = COALESCE(pl.linked_object_id, o.id)
LEFT JOIN LATERAL (SELECT l.engine_id FROM legacy_key_ids l WHERE l.object_id = o.id ORDER BY l.engine_id LIMIT 1) lk
       ON o.engine_id IS NULL
WHERE o.object_type = 'PrivateKey'
   OR (o.object_type = 'PublicKey'
       AND NOT EXISTS (SELECT 1 FROM object_links x WHERE x.object_id = o.id AND x.link_type = 'PrivateKeyLink'));`

// createConvertPendingKeys converts every kms_keys row that has no legacy_key_ids entry yet. The kms migration calls it
// once; the ca and va migrations call it again for the rows ca-to-kms-migration and ca/20261030120000 add in between.
const createConvertPendingKeys = `
CREATE FUNCTION kms.convert_pending_keys() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = kms, pg_temp AS $fn$
DECLARE
	r record;
	obj_id text;
	pub_id text;
	nm text;
	n integer := 0;
BEGIN
	FOR r IN
		SELECT k.* FROM kms.kms_keys k
		WHERE NOT EXISTS (SELECT 1 FROM kms.legacy_key_ids l WHERE l.engine_id = k.engine_id AND l.key_id = k.key_id)
		-- person-set names first: a generated name that meets one in this batch is the one suffixed (the C2 name rule)
		ORDER BY (COALESCE(k.name, '') ~ '^Key For (CA|Cert) CN=' OR NOT COALESCE(k.has_private_key, true)), k.engine_id, k.key_id
	LOOP
		nm := NULLIF(r.name, '');
		IF nm IS NOT NULL AND EXISTS (SELECT 1 FROM kms.managed_objects WHERE name = nm) THEN
			IF nm !~ '^Key For (CA|Cert) CN=' AND COALESCE(r.has_private_key, true) THEN
				RAISE EXCEPTION 'duplicate key name "%" (engine %, key %): key names are unique, rename the key before migrating',
					nm, r.engine_id, r.key_id;
			END IF;
			nm := r.name || ' · ' || left(r.id, 8);
			IF EXISTS (SELECT 1 FROM kms.managed_objects WHERE name = nm) THEN
				nm := r.name || ' · ' || r.id;
			END IF;
		END IF;

		IF COALESCE(r.has_private_key, true) THEN
			obj_id := r.id;
			pub_id := gen_random_uuid()::text;
			INSERT INTO kms.managed_objects (id, object_type, engine_id, engine_key_id, state, cryptographic_algorithm,
				cryptographic_length, cryptographic_usage_mask, name, digest, sensitive, extractable, never_extractable,
				always_sensitive, initial_date, activation_date, last_change_date, original_creation_date, metadata)
			VALUES (obj_id, 'PrivateKey', r.engine_id, r.key_id, 'Active', r.algorithm, r.size, 12289, nm, r.digest,
				false, false, true, false, r.creation_ts, r.creation_ts, r.creation_ts, r.creation_ts,
				COALESCE(r.metadata, '{}'::jsonb));
			INSERT INTO kms.managed_objects (id, object_type, engine_id, engine_key_id, state, cryptographic_algorithm,
				cryptographic_length, cryptographic_usage_mask, name, digest, sensitive, extractable, never_extractable,
				always_sensitive, initial_date, activation_date, last_change_date, original_creation_date, metadata)
			VALUES (pub_id, 'PublicKey', NULL, NULL, 'Active', r.algorithm, r.size, 2, NULL, r.digest,
				false, true, false, false, r.creation_ts, r.creation_ts, r.creation_ts, r.creation_ts, '{}'::jsonb);
			INSERT INTO kms.public_keys (object_id, key_format_type, key_value) VALUES (pub_id, 'X_509', r.public_key);
			INSERT INTO kms.object_links (object_id, link_type, linked_object_id)
			VALUES (obj_id, 'PublicKeyLink', pub_id), (pub_id, 'PrivateKeyLink', obj_id);
		ELSE
			obj_id := r.id;
			INSERT INTO kms.managed_objects (id, object_type, engine_id, engine_key_id, state, cryptographic_algorithm,
				cryptographic_length, cryptographic_usage_mask, name, digest, sensitive, extractable, never_extractable,
				always_sensitive, initial_date, activation_date, last_change_date, original_creation_date, metadata)
			VALUES (obj_id, 'PublicKey', NULL, NULL, 'Active', r.algorithm, r.size, 2, nm, r.digest,
				false, true, false, false, r.creation_ts, r.creation_ts, r.creation_ts, r.creation_ts,
				COALESCE(r.metadata, '{}'::jsonb));
			INSERT INTO kms.public_keys (object_id, key_format_type, key_value) VALUES (obj_id, 'X_509', r.public_key);
		END IF;

		INSERT INTO kms.object_attributes (object_id, attribute_name, attribute_index, attribute_value)
		SELECT obj_id, 'Alternative Name', (row_number() OVER (ORDER BY t.ord) - 1)::integer,
		       jsonb_build_object('value', t.alias, 'type', 'UninterpretedTextString')
		FROM jsonb_array_elements_text(COALESCE(r.aliases, '[]'::jsonb)) WITH ORDINALITY AS t(alias, ord)
		WHERE t.alias NOT LIKE 'pkcs11:%';

		INSERT INTO kms.object_attributes (object_id, attribute_name, attribute_index, attribute_value)
		SELECT obj_id, 'Object Group', (t.ord - 1)::integer, to_jsonb(t.tag)
		FROM jsonb_array_elements_text(COALESCE(r.tags, '[]'::jsonb)) WITH ORDINALITY AS t(tag, ord);

		INSERT INTO kms.legacy_key_ids (engine_id, key_id, object_id) VALUES (r.engine_id, r.key_id, obj_id);
		n := n + 1;
	END LOOP;
	RETURN n;
END
$fn$;`
