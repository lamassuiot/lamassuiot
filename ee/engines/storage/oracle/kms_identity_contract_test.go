// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package oracle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"gorm.io/gorm"
)

// testKMSKeyIdentityContract checks the key identity of RFC-008 (docs/internal-specs/rfc-008-kms-key-identity.md)
// the same way on every repository: the id and digest a key gets when stored, the lookups by them, the alias a
// rename keeps and the private key a later import records.
func testKMSKeyIdentityContract(t *testing.T, ctx context.Context, repos ...kmsContractRepository) {
	t.Helper()
	for _, contract := range repos {
		t.Run(contract.name+" key identity", func(t *testing.T) {
			store := contract.repo
			var stored [][2]string
			insert := func(t *testing.T, key *models.Key) (*models.Key, error) {
				t.Helper()
				if key.Name == "" {
					key.Name = key.KeyID
				}
				key.Algorithm, key.Size, key.CreationTS = "ECDSA", 256, time.Now().UTC().Truncate(time.Second)
				key.Aliases, key.Tags, key.Metadata = []string{}, []string{}, map[string]any{}
				got, err := store.Insert(ctx, key)
				if err == nil {
					stored = append(stored, [2]string{key.KeyID, key.EngineID})
				}
				return got, err
			}
			t.Cleanup(func() {
				for _, k := range stored {
					// a renamed key is deleted under its new name below
					_ = store.Delete(ctx, k[0], k[1])
				}
			})

			publicKey, digest := testStoredPublicKey(t)
			first, err := insert(t, &models.Key{KeyID: digest, EngineID: "identity-1", PublicKey: publicKey, HasPrivateKey: true})
			if err != nil {
				t.Fatal(err)
			}
			// the same public key in a second engine, held there under another name
			second, err := insert(t, &models.Key{KeyID: "a-name-of-its-own", EngineID: "identity-2", PublicKey: publicKey, HasPrivateKey: true})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("insert assigns the id and derives the digest", func(t *testing.T) {
				if !chelpers.IsKeyUUID(first.ID) || strings.ToLower(first.ID) != first.ID {
					t.Errorf("id = %q, want a lowercase UUID", first.ID)
				}
				if first.Digest != digest || second.Digest != digest {
					t.Errorf("digests = %q, %q, want %q", first.Digest, second.Digest, digest)
				}
				if first.ID == second.ID {
					t.Error("two keys got the same id")
				}
			})

			t.Run("a public key is stored once per engine, whatever its name", func(t *testing.T) {
				if _, err := insert(t, &models.Key{KeyID: "yet-another-name", EngineID: "identity-1", PublicKey: publicKey}); !errors.Is(err, errs.ErrKeyAlreadyExists) {
					t.Errorf("same public key under another name: %v, want ErrKeyAlreadyExists", err)
				}
				if _, err := insert(t, &models.Key{KeyID: digest, EngineID: "identity-1", PublicKey: publicKey}); !errors.Is(err, errs.ErrKeyAlreadyExists) {
					t.Errorf("same key_id: %v, want ErrKeyAlreadyExists", err)
				}
			})

			t.Run("a public key that is not one is not stored", func(t *testing.T) {
				if _, err := insert(t, &models.Key{KeyID: "garbled", EngineID: "identity-3", PublicKey: "not-a-public-key"}); err == nil {
					t.Error("a key whose public key cannot be read was stored")
				}
			})

			t.Run("SelectExistsByID finds the key, in any case", func(t *testing.T) {
				for _, id := range []string{second.ID, strings.ToUpper(second.ID)} {
					exists, key, err := store.SelectExistsByID(ctx, id)
					if err != nil || !exists || key.EngineID != "identity-2" || key.ID != second.ID || key.Digest != digest {
						t.Errorf("SelectExistsByID(%q) = %v, %+v, %v", id, exists, key, err)
					}
				}
			})

			t.Run("SelectExistsByID finds nothing for an unknown id or something that is not an id", func(t *testing.T) {
				for _, id := range []string{"0190a6c4-7f3e-7b2a-9c1d-3e5f6a7b8c99", "not-an-id", "", digest} {
					exists, key, err := store.SelectExistsByID(ctx, id)
					if err != nil || exists || key != nil {
						t.Errorf("SelectExistsByID(%q) = %v, %+v, %v", id, exists, key, err)
					}
				}
			})

			t.Run("SelectByDigest returns the copy of every engine", func(t *testing.T) {
				keys, err := store.SelectByDigest(ctx, digest)
				if err != nil || len(keys) != 2 || keys[0].EngineID != "identity-1" || keys[1].EngineID != "identity-2" {
					t.Errorf("SelectByDigest = %+v, %v", keys, err)
				}
				keys, err = store.SelectByDigest(ctx, strings.Repeat("0", 64))
				if err != nil || len(keys) != 0 {
					t.Errorf("SelectByDigest of an unknown digest = %+v, %v", keys, err)
				}
			})

			t.Run("an update keeps the id and the digest", func(t *testing.T) {
				changed := *second
				changed.Name = "renamed"
				changed.ID = "" // a key rebuilt without its id is still updated, not inserted
				changed.Digest = strings.Repeat("0", 64)
				if _, err := store.Update(ctx, &changed); err != nil {
					t.Fatal(err)
				}
				exists, key, err := store.SelectExistsByID(ctx, second.ID)
				if err != nil || !exists || key.Name != "renamed" || key.Digest != digest {
					t.Errorf("after update: %v, %+v, %v", exists, key, err)
				}
			})

			t.Run("an update of a key that is not stored reports it missing and stores nothing", func(t *testing.T) {
				otherPublicKey, _ := testStoredPublicKey(t)
				missing := &models.Key{KeyID: "never-stored", EngineID: "identity-1", Name: "x", Algorithm: "ECDSA", Size: 256, PublicKey: otherPublicKey,
					CreationTS: time.Now().UTC().Truncate(time.Second), Aliases: []string{}, Tags: []string{}, Metadata: map[string]any{}}
				if _, err := store.Update(ctx, missing); !errors.Is(err, gorm.ErrRecordNotFound) {
					t.Errorf("update of a missing key: %v, want gorm.ErrRecordNotFound", err)
				}
				if keys, err := store.SelectByKeyID(ctx, "never-stored"); err != nil || len(keys) != 0 {
					t.Errorf("the missing key was stored: %+v, %v", keys, err)
				}
			})

			t.Run("a rename keeps as alias only an old name that can still address the key", func(t *testing.T) {
				pubA, digA := testStoredPublicKey(t)
				pubB, digB := testStoredPublicKey(t)
				const shared = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0"
				legacy := strings.Repeat("7f", 32) // a SKI with the shape of a digest
				for _, k := range []*models.Key{
					{KeyID: shared, EngineID: "identity-r1", PublicKey: pubA},
					{KeyID: shared, EngineID: "identity-r2", PublicKey: pubA},
					{KeyID: legacy, EngineID: "identity-r1", PublicKey: pubB},
				} {
					if _, err := insert(t, k); err != nil {
						t.Fatal(err)
					}
				}
				t.Cleanup(func() {
					_ = store.Delete(ctx, digA, "identity-r1")
					_ = store.Delete(ctx, digB, "identity-r1")
				})
				noop := func() error { return nil }

				if renamed, err := store.RenameKey(ctx, "identity-r1", shared, digA, noop); err != nil || !renamed {
					t.Fatalf("rename of a shared name: %v, %v", renamed, err)
				}
				if _, k, err := store.SelectExistsByKeyID(ctx, digA, "identity-r1"); err != nil || slices.Contains(k.Aliases, shared) {
					t.Errorf("another key still has the old name, so it must not stay as an alias: %+v, %v", k, err)
				}

				if renamed, err := store.RenameKey(ctx, "identity-r1", legacy, digB, noop); err != nil || !renamed {
					t.Fatalf("rename of a digest-shaped name: %v, %v", renamed, err)
				}
				if _, k, err := store.SelectExistsByKeyID(ctx, digB, "identity-r1"); err != nil || slices.Contains(k.Aliases, legacy) {
					t.Errorf("a name shaped like a digest is never read as an alias: %+v, %v", k, err)
				}
			})

			t.Run("RecordPrivateKey writes only the private key and an empty name", func(t *testing.T) {
				pub, _ := testStoredPublicKey(t)
				read, err := insert(t, &models.Key{KeyID: "public-only", EngineID: "identity-p", Name: " ", PublicKey: pub})
				if err != nil {
					t.Fatal(err)
				}
				// Oracle reads an empty string as NULL: blank the name after the insert helper set a default one.
				blank := *read
				blank.Name = ""
				blank.Aliases = []string{"added meanwhile"}
				blank.Tags = []string{"tagged meanwhile"}
				blank.Metadata = map[string]any{"edited": "meanwhile"}
				if _, err := store.Update(ctx, &blank); err != nil {
					t.Fatal(err)
				}

				got, err := store.RecordPrivateKey(ctx, "public-only", "identity-p", "imported")
				if err != nil || !got.HasPrivateKey || got.Name != "imported" || got.ID != read.ID {
					t.Fatalf("RecordPrivateKey = %+v, %v", got, err)
				}
				_, stored, err := store.SelectExistsByKeyID(ctx, "public-only", "identity-p")
				if err != nil || !stored.HasPrivateKey || !slices.Equal(stored.Aliases, []string{"added meanwhile"}) ||
					!slices.Equal(stored.Tags, []string{"tagged meanwhile"}) || stored.Metadata["edited"] != "meanwhile" {
					t.Errorf("the changes saved after the row was read were lost: %+v, %v", stored, err)
				}

				got, err = store.RecordPrivateKey(ctx, "public-only", "identity-p", "another")
				if err != nil || got.Name != "imported" {
					t.Errorf("a key that has a name keeps it: %+v, %v", got, err)
				}
				if _, err := store.RecordPrivateKey(ctx, "missing", "identity-p", "imported"); !errors.Is(err, errs.ErrKeyNotFound) {
					t.Errorf("RecordPrivateKey of a missing key: %v, want ErrKeyNotFound", err)
				}
				if _, err := store.RecordPrivateKey(ctx, "public-only", "identity-other", "imported"); !errors.Is(err, errs.ErrKeyNotFound) {
					t.Errorf("the key_id of another engine matched: %v, want ErrKeyNotFound", err)
				}
			})
		})
	}
}
