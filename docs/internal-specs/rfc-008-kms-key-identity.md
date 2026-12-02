# RFC-008: KMS Key Identity

| Status | Implemented |
|:---|:---|
| **Date** | 2026-11-24 |
| **Authors** | Engineering Team |
| **Focus** | KMS, CA Service, VA, `ca-to-kms-migration` |
| **Implementation Status** | Phases 1, 2 and 3a done; Phase 3b (references) done by KMIP 2.1 phase C2 (managed objects), which supersedes parts of 5.2 and 7 as noted there |

## 1. Abstract

A KMS key is identified today by `(key_id, engine_id)`, where `key_id` is the name the crypto engine gives the key. This RFC gives every key two identifiers that do not depend on the engine, a UUID `id` and the `digest` of its public key, and makes `key_id` (later `engine_key_id`) only the name of the object inside the engine.

## 2. Motivation

- **Keys that exist twice.** `ca-to-kms-migration` registered the key of each CA under the CA's `subject_key_id`. A CA imported with its key since 3.7 already has that key in the KMS under the digest of its public key, so the tool added a second row that no engine holds (`has_private_key = true`, nothing behind it). Signing with it fails, and deleting it answers "key not found".
- **Names that are not a digest.** Keys of CAs imported before the KMS are held by their engine under the SKI their issuer wrote. A SKI is not a function of the key and is not canonical (`aa:bb`, a serial number, 40 or 64 hex characters), so it cannot identify a key.
- **No database guard.** Nothing stops a public key being stored twice in one engine.

## 3. Goals

1. A key has an `id` (UUID) assigned once and never changed, and a `digest` that is the hex SHA-256 of the DER SubjectPublicKeyInfo of its public key (64 characters).
2. Within an engine a public key is stored once: `UNIQUE (digest, engine_id)`.
3. A key is found by `id`, `digest` or alias. An alias can never be written in the form of an `id` or a `digest`.
4. The VA and the CA keep working: what references a key does so by `id`.
5. No migration needs to rename an object inside a crypto engine.

## 4. Non-Goals

- Renaming keys in the engines: `NormalizeKeyNames` does that, at startup and on demand.
- Removing `ca-to-kms-migration`: CAs managed or imported with a key before the KMS have no row in the KMS, and the `ca` migration needs one.

## 5. Design

### 5.1 `kms_keys`

| Column | Meaning |
|:---|:---|
| `id` text | A UUID in lowercase canonical form, assigned by the database (`gen_random_uuid()`) and checked by a constraint. Text and not `uuid` because the authorization policies filter it as a string. |
| `digest` text | Digest of the public key, checked against `^[0-9a-f]{64}$`. |
| `key_id` text | Name of the object in the crypto engine. Renamed `engine_key_id` in Phase 3. |

A key whose engine object is named by its SKI keeps that name until `NormalizeKeyNames` renames the object to its digest and keeps the SKI as an alias. Once every key is normalized the engine name is the digest, `engine_key_id` is redundant and a later migration drops it. The name is deliberately not stored as an alias: an alias is a list a user can edit, with no uniqueness in the database, and the engine name of a key must be exactly one value that nobody can lose.

### 5.2 Resolution

An identifier resolves, in this order, as:

1. a PKCS#11 URI (`pkcs11:token-id=<engine>;id=<id>;...`); since C2 `id=` carries the key's `id`, and a URI stored before, with the engine name of the key, resolves through `kms.legacy_key_ids`;
2. an `id`, when it has the shape of a UUID (any case);
3. a `digest`, when it has the shape of 64 hexadecimal digits (any case, compared in lowercase);
4. ~~the name of the key in its engine (`key_id`)~~: removed by C2 (D14), the engine's reference is internal;
5. an alias, but only when the identifier has neither of the shapes of steps 2 and 3. Aliases are unique since C2; an alias two keys share in data from before answers `400` (ambiguous).

A digest held by several engines does not name a single key: the caller must give the `id` or the PKCS#11 URI, and gets `the public key is held by several engines` otherwise.

An identifier shaped like an id or a digest that matches nothing is "not found". It is never looked up as an alias: an alias of that shape would otherwise answer for a key that does not exist, and a client that asks for the key with a given digest could be handed another key.

### 5.2.1 Aliases

`UpdateKeyAliases` refuses (`400`, `alias must not look like a key id (UUID), a key digest (64 hexadecimal digits) or a pkcs11 URI`) an alias that is a UUID, is 64 hexadecimal digits in either case, or starts with `pkcs11:`. It refuses an alias another key already has (`409` since C2, where aliases are unique and a bare `key_id` is no longer an identifier, so the check against every `key_id` is gone). A SHA-256 digest has 64 hexadecimal digits; the 40 of a SHA-1 SKI are not a digest, so a SKI is a valid alias.

The `kms` migration drops the aliases already stored with an id or a digest shape: they could never be used again.

### 5.3 Phases

1. **Migration tool (done).** The tool also looks a key up by the digest of its public key in the engine and skips it when the KMS has it. CAs imported before the KMS are still registered under their SKI. The upgrade order is the tool, then the `kms`, `ca` and `va` migrations, as the Helm chart runs them. The tool therefore works on the `kms` schema of 3.8: without the `digest` column it computes the digest of the stored public keys itself, writes the columns of 3.8, and leaves the digest of what it registers to the `kms` migration. It upgrades a 3.8 database only (3.8.0 and 3.8.1 leave the same schemas): it reads the goose versions of the `ca` and `kms` schemas and runs while `ca` is at its 3.8 version, or past it but short of `20261030120000` (the migration that makes certificates reference their keys, where a `ca` migration run before the tool stops), and `kms` at its 3.8 version or later. Once `ca` has that migration it does nothing, so the Helm hook can stay for later upgrades; any other database, such as a 3.7 one, is refused before anything is written.
2. **Schema, additive (done).** Migration `kms/20261124100000_kms_key_identity.sql` adds `id` and `digest`, removes the duplicates the earlier tool left (keeping the row named by the digest, moving certificate and CRL-signer references to it, and keeping the aliases and the old name as aliases) and adds `UNIQUE (digest, engine_id)`. It stops, listing them, when it cannot tell which duplicate the engine holds, or when a public key cannot be read. The storage computes `digest` on insert. `id` and `digest` are not in the API yet.
3. **Resolution, aliases and API (done, 3a).** `GetKey` resolves as in 5.2 through two new storage lookups (`SelectExistsByID`, `SelectByDigest`), alias writes are validated as in 5.2.1, and `id` and `digest` are part of the API (`Key`, `kms-openapi.yaml`, `pki.json`). The HTTP client maps the errors of `GetKey` and `UpdateKeyAliases`.
4. **References (done by KMIP C2, 3b).** C2 goes further than this phase planned: keys become KMIP managed objects (`kms.managed_objects`, a pair being a private key object linked to a public key object), and `ca.certificates.key_id` and `va.crl_settings.signer_key_id` reference `kms.managed_objects(id)` (`signer_engine_id` is dropped). A converted key keeps its `id` and `digest`; `key_id` becomes `engine_key_id`, internal to the KMS, and leaves the API, the events and the authorization schema. `kms.legacy_key_ids` maps every `(engine_id, key_id)` to its object, so PKCS#11 URIs stored before still resolve. A bare `key_id` no longer resolves, aliases are unique, and key names are unique (generated duplicates get a suffix of their id; duplicates set by a person stop the upgrade). `ca-to-kms-migration` keeps writing `kms_keys`, which stays, frozen, until the next release; the `ca` and `va` C2 migrations convert what it added (`kms.convert_pending_keys()`). `NormalizeKeyNames` and `crypto_engines.migrate_keys_format` are retired: a key keeps the reference its engine gives it.

The phases are separate commits of one change so that each leaves the repository passing its tests: renaming the column and moving the references change what the code writes, so they go with the code.

## 6. Backward Compatibility

Phase 2 is additive for readers of the table. Removing a duplicate row is not reversible by the `Down` migration; the row held nothing the survivor lacks. If the engine also held the key under the removed name, that copy stays in the engine, unreferenced.

## 7. Security Considerations

- A removed duplicate is only ever one the database can show to be redundant: the survivor is named by the digest and has a private key whenever the removed row has one. Anything else aborts the migration.
- Aliases merged into the survivor are checked against the `key_id` of every key, so a merged alias cannot start addressing another key.
- An id or a digest is never resolved through an alias (5.2), so nobody who can write aliases can make an identifier that names a key by its content answer with another key.
- The `digest` is derived from the stored public key, never taken from a client, and is not updatable.
- The migration uses fixed schema names and parameters in the dynamic statements.
- `POST /keys/import` needs only the global `create` permission. When the KMS has a key with the public key only for the imported key, the import completes it (since C2: a new private key object linked to that public key object) and returns it: the caller reads its name, aliases, tags and metadata, and makes it able to sign, without `read` or `update` on it. The `409` for a key the engine already holds gives its `id`. This is accepted: only who holds the private key gets there, and they can already sign with it outside Lamassu. A key that records the private key answers `409` without asking the engine: the database says whether the KMS holds a key, so a key the engine lost is not restored by importing it again.

## 8. Alternatives Considered

- **Rename `key_id` to `digest`.** Rows of keys held under their SKI would lose the name their engine knows them by.
- **Keep the engine name as an alias.** See 5.1.
- **Remove `ca-to-kms-migration`.** It removes the duplicates for CAs imported since 3.7 but leaves CAs older than the KMS without a key row, and the `ca` migration fails on them ("unresolved certificate key").

## 9. Open Questions

- ~~Does the API keep a `key_id` field next to `id` and `digest` once `key_id` becomes `engine_key_id`?~~ Decided by C2 (D13): no. `engine_key_id` is internal; the API exposes `id`, `public_key_id` and `digest`.
