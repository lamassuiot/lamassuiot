// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package migrations

// KMSKeyIdentity gives every KMS key the two identifiers of RFC-008
// (docs/internal-specs/rfc-008-kms-key-identity.md) that do not depend on how its crypto engine names it:
//
//   - id: a UUID the database assigns, in lowercase canonical form, that nothing about the key can change;
//   - digest: the hex SHA-256 of the DER SubjectPublicKeyInfo of its public key. Within an engine a public key
//     is stored once, which UNIQUE (digest, engine_id) enforces.
//
// It mirrors the PostgreSQL migration kms/20261124100000_kms_key_identity.sql except for the clean-up of the
// duplicates and aliases that earlier versions left: Oracle has no installation older than this engine, so a
// duplicate makes the migration fail instead of being resolved.
func KMSKeyIdentity() Migration {
	return Migration{
		Version: 10,
		Name:    "kms key identity",
		Statements: []string{
			// DEFAULT ON NULL also applies when an insert gives the column an empty string, which Oracle reads as NULL.
			`ALTER TABLE kms_keys ADD (
				id VARCHAR2(36 CHAR) DEFAULT ON NULL LOWER(REGEXP_REPLACE(RAWTOHEX(UUID()), '^(.{8})(.{4})(.{4})(.{4})(.{12})$', '\1-\2-\3-\4-\5')) NOT NULL,
				digest VARCHAR2(64 CHAR)
			)`,
			// public_key is the base64 of a PEM "PUBLIC KEY" block. A key whose public key cannot be read is refused
			// rather than given an invented digest.
			`DECLARE
				pem VARCHAR2(32767);
				bad VARCHAR2(32767);
			BEGIN
				FOR k IN (SELECT key_id, engine_id, public_key FROM kms_keys WHERE digest IS NULL ORDER BY engine_id, key_id) LOOP
					BEGIN
						pem := UTL_RAW.CAST_TO_VARCHAR2(UTL_ENCODE.BASE64_DECODE(UTL_RAW.CAST_TO_RAW(DBMS_LOB.SUBSTR(k.public_key, 32767, 1))));
						IF pem IS NULL OR NOT REGEXP_LIKE(pem, '^\s*-----BEGIN PUBLIC KEY-----', 'c') THEN
							RAISE_APPLICATION_ERROR(-20001, 'not a PEM public key');
						END IF;
						UPDATE kms_keys
						SET digest = LOWER(RAWTOHEX(STANDARD_HASH(UTL_ENCODE.BASE64_DECODE(UTL_RAW.CAST_TO_RAW(REGEXP_REPLACE(pem, '-----[A-Z ]+-----|\s', ''))), 'SHA256')))
						WHERE key_id = k.key_id AND engine_id = k.engine_id;
					EXCEPTION WHEN OTHERS THEN
						bad := SUBSTR(bad || CASE WHEN bad IS NULL THEN '' ELSE ', ' END || k.key_id || ' (engine ' || k.engine_id || ')', 1, 1800);
					END;
				END LOOP;
				IF bad IS NOT NULL THEN
					RAISE_APPLICATION_ERROR(-20001, 'cannot compute the digest of the public key of: ' || bad || '. Repair or delete these keys before migrating');
				END IF;
			END;`,
			`ALTER TABLE kms_keys MODIFY (digest NOT NULL)`,
			`ALTER TABLE kms_keys ADD CONSTRAINT lamassu_kms_keys_digest_format CHECK (REGEXP_LIKE(digest, '^[0-9a-f]{64}$', 'c'))`,
			`ALTER TABLE kms_keys ADD CONSTRAINT lamassu_kms_keys_id_format CHECK (REGEXP_LIKE(id, '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', 'c'))`,
			`ALTER TABLE kms_keys ADD CONSTRAINT lamassu_kms_keys_digest_uk UNIQUE (digest, engine_id)`,
			// the target later references to a key point at
			`ALTER TABLE kms_keys ADD CONSTRAINT lamassu_kms_keys_id_uk UNIQUE (id)`,
		},
	}
}
