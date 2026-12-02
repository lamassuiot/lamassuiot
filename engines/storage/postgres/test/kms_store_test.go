package postgrestest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newPairKey(engineID, name string) *models.Key {
	return &models.Key{
		EngineID: engineID, EngineKeyID: "ref-" + name, Name: name, Algorithm: "ECDSA", Size: 256,
		PublicKey: "pub-" + name, Digest: fakeDigest(name), HasPrivateKey: true,
		CreationTS: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Aliases:    []string{"alias-" + name}, Tags: []string{"t1", "t2"}, Metadata: map[string]any{"m": "v"},
	}
}

// The KMS stores a key pair as two managed objects and reads it back as one row of kms_keys_view (C2).
func TestKMSStoreManagedObjects(t *testing.T) {
	suite, kms, certs := newKMSAndCertStores(t)
	ctx := context.Background()

	t.Run("a pair is stored and read back as one key", func(t *testing.T) {
		in := newPairKey("e1", "pair")
		in.ID, in.PublicKeyID = "3f2a9c1e-5b7d-4c1a-9e2f-0a1b2c3d4e5f", "8c4d2b7a-1e3f-4a5b-8c6d-9e0f1a2b3c4d"
		stored, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		assert.Equal(t, in.ID, stored.ID)
		assert.Equal(t, in.PublicKeyID, stored.PublicKeyID)
		assert.Equal(t, "e1", stored.EngineID)
		assert.Equal(t, "ref-pair", stored.EngineKeyID)
		assert.Equal(t, "pair", stored.Name)
		assert.Equal(t, fakeDigest("pair"), stored.Digest)
		assert.Equal(t, "pub-pair", stored.PublicKey)
		assert.True(t, stored.HasPrivateKey)
		assert.Equal(t, "PrivateKey", stored.ObjectType)
		assert.Equal(t, "Active", stored.State)
		assert.Equal(t, 12289, stored.CryptographicUsageMask)
		assert.Equal(t, []string{"alias-pair"}, stored.Aliases)
		assert.Equal(t, []string{"t1", "t2"}, stored.Tags)
		assert.Equal(t, map[string]any{"m": "v"}, stored.Metadata)
		assert.True(t, in.CreationTS.Equal(stored.CreationTS))
		assert.Equal(t, "pkcs11:token-id=e1;id="+in.ID+";type=private", stored.PKCS11URI)

		found, byID, err := kms.SelectExistsByID(ctx, "3F2A9C1E-5B7D-4C1A-9E2F-0A1B2C3D4E5F")
		require.NoError(t, err)
		require.True(t, found, "ids are matched in any case")
		assert.Equal(t, in.ID, byID.ID)

		found, _, err = kms.SelectExistsByID(ctx, in.PublicKeyID)
		require.NoError(t, err)
		assert.False(t, found, "the public half of a pair is not a REST row")

		byDigest, err := kms.SelectByDigest(ctx, fakeDigest("pair"))
		require.NoError(t, err)
		require.Len(t, byDigest, 1)

		found, byRef, err := kms.SelectByEngineKeyID(ctx, "e1", "ref-pair")
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, in.ID, byRef.ID)

		found, byName, err := kms.SelectExistsByName(ctx, "pair")
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, in.ID, byName.ID)
	})

	t.Run("names are unique", func(t *testing.T) {
		dup := newPairKey("e2", "pair")
		dup.Digest, dup.EngineKeyID, dup.Aliases = fakeDigest("other"), "ref-other", nil
		_, err := kms.Insert(ctx, dup)
		assert.ErrorIs(t, err, errs.ErrKeyNameExists)
	})

	t.Run("an engine holds a public key once", func(t *testing.T) {
		again := newPairKey("e1", "again")
		again.Digest = fakeDigest("pair")
		_, err := kms.Insert(ctx, again)
		assert.ErrorIs(t, err, errs.ErrKeyAlreadyExists)
	})

	t.Run("an empty name is no name, and several keys can have none", func(t *testing.T) {
		for _, n := range []string{"anon-1", "anon-2"} {
			k := newPairKey("e1", n)
			k.Name, k.Aliases = "", nil
			stored, err := kms.Insert(ctx, k)
			require.NoError(t, err)
			assert.Empty(t, stored.Name)
		}
	})

	t.Run("aliases are searched, all matches returned", func(t *testing.T) {
		keys, err := kms.SelectByAlias(ctx, "alias-pair")
		require.NoError(t, err)
		require.Len(t, keys, 1)
		keys, err = kms.SelectByAlias(ctx, "nobody")
		require.NoError(t, err)
		assert.Empty(t, keys)
	})

	t.Run("update writes name, aliases, tags and metadata", func(t *testing.T) {
		_, key, err := kms.SelectExistsByName(ctx, "pair")
		require.NoError(t, err)
		key.Name, key.Aliases, key.Tags, key.Metadata = "renamed", []string{"b", "a"}, []string{}, map[string]any{"x": 1.0}
		updated, err := kms.Update(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "renamed", updated.Name)
		assert.Equal(t, []string{"b", "a"}, updated.Aliases)
		assert.Equal(t, []string{}, updated.Tags)
		assert.Equal(t, map[string]any{"x": 1.0}, updated.Metadata)

		_, other, err := kms.SelectExistsByName(ctx, "anon-1")
		require.NoError(t, err)
		require.Nil(t, other)
		keys, err := kms.SelectByDigest(ctx, fakeDigest("anon-1"))
		require.NoError(t, err)
		require.Len(t, keys, 1)
		keys[0].Name = "renamed"
		_, err = kms.Update(ctx, keys[0])
		assert.ErrorIs(t, err, errs.ErrKeyNameExists)
	})

	t.Run("a public-only key, then its private key completes the pair", func(t *testing.T) {
		pub := newPairKey("", "orphan")
		pub.HasPrivateKey, pub.EngineKeyID, pub.Name, pub.Aliases = false, "", "Root CA", []string{"root"}
		pub.ID = "51e0c7d2-9a8b-4c3d-b2e1-f0a9b8c7d6e5"
		stored, err := kms.Insert(ctx, pub)
		require.NoError(t, err)
		assert.False(t, stored.HasPrivateKey)
		assert.Equal(t, stored.ID, stored.PublicKeyID)
		assert.Empty(t, stored.PKCS11URI, "no engine, no PKCS#11 URI")

		// a certificate references the public-only key
		cert := certificateOfKey(t, 900, "e3", stored.ID)
		_, err = certs.Insert(ctx, cert)
		require.NoError(t, err)

		// The KMS knows only the engine's reference of the imported private key: the material is the public key's.
		priv := &models.Key{ID: "0d9e8f7a-6b5c-4d3e-a2f1-e0d9c8b7a6f5", EngineID: "e3", EngineKeyID: "revived-ref"}
		pair, err := kms.CompletePair(ctx, stored.ID, priv)
		require.NoError(t, err)
		assert.Equal(t, stored.Digest, pair.Digest, "the private object has the digest of its public key")
		assert.Equal(t, stored.Algorithm, pair.Algorithm)
		assert.Equal(t, stored.Size, pair.Size)
		assert.Equal(t, stored.PublicKey, pair.PublicKey)
		assert.False(t, pair.CreationTS.IsZero(), "the private object has a creation date")
		assert.Equal(t, "PrivateKey", pair.ObjectType)
		assert.Equal(t, priv.ID, pair.ID, "the row is the pair now, under the private object's id")
		assert.Equal(t, stored.ID, pair.PublicKeyID)
		assert.True(t, pair.HasPrivateKey)
		assert.Equal(t, "e3", pair.EngineID)
		assert.Equal(t, "Root CA", pair.Name, "the pair keeps the name of the public-only key")
		assert.Equal(t, []string{"root"}, pair.Aliases)

		found, _, err := kms.SelectExistsByID(ctx, stored.ID)
		require.NoError(t, err)
		assert.False(t, found, "the old id is the pair's public half")

		var has bool
		require.NoError(t, suite.DB["ca"].Raw(`SELECT has_private_key FROM certificates_view WHERE serial_number = ?`, cert.SerialNumber).Scan(&has).Error)
		assert.True(t, has, "the certificate's key has a private key again")
	})

	t.Run("delete removes both halves, runs fn in the transaction and refuses a key in use", func(t *testing.T) {
		in := newPairKey("e1", "doomed")
		in.Aliases = nil
		stored, err := kms.Insert(ctx, in)
		require.NoError(t, err)

		boom := errors.New("engine refused")
		err = kms.DeleteWith(ctx, stored.ID, func() error { return boom })
		assert.ErrorIs(t, err, boom)
		found, _, err := kms.SelectExistsByID(ctx, stored.ID)
		require.NoError(t, err)
		assert.True(t, found, "an fn error keeps the key")

		ran := false
		require.NoError(t, kms.DeleteWith(ctx, stored.ID, func() error { ran = true; return nil }))
		assert.True(t, ran)
		var objects int64
		require.NoError(t, suite.DB["kms"].Raw(`SELECT count(*) FROM managed_objects WHERE id IN (?, ?)`, stored.ID, stored.PublicKeyID).Scan(&objects).Error)
		assert.Zero(t, objects)

		assert.ErrorIs(t, kms.DeleteWith(ctx, stored.ID, func() error { return nil }), errs.ErrKeyNotFound)

		used := newPairKey("e1", "used")
		used.Aliases = nil
		usedKey, err := kms.Insert(ctx, used)
		require.NoError(t, err)
		_, err = certs.Insert(ctx, certificateOfKey(t, 901, "e1", usedKey.ID))
		require.NoError(t, err)
		called := false
		err = kms.DeleteWith(ctx, usedKey.ID, func() error { called = true; return nil })
		assert.ErrorIs(t, err, errs.ErrKeyInUse)
		assert.False(t, called)
	})
}

// A PKCS#11 URI a client stored before C2 names the key by its old (engine, key_id).
func TestKMSStoreSelectByLegacyID(t *testing.T) {
	suite, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()

	stored, err := kms.Insert(ctx, newPairKey("e1", "legacy"))
	require.NoError(t, err)
	require.NoError(t, suite.DB["kms"].Exec(`INSERT INTO legacy_key_ids (engine_id, key_id, object_id) VALUES ('e1', 'old-ski', ?)`, stored.ID).Error)

	found, key, err := kms.SelectByLegacyID(ctx, "e1", "old-ski")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, stored.ID, key.ID)

	found, _, err = kms.SelectByLegacyID(ctx, "e2", "old-ski")
	require.NoError(t, err)
	assert.False(t, found)
}

// certificateOfKey is a test certificate that references the key with that id.
func certificateOfKey(t *testing.T, serial int, engineID, keyID string) *models.Certificate {
	t.Helper()
	cert := newTestCertificate(t, serial, "", "")
	cert.EngineID, cert.KeyID = engineID, keyID
	return cert
}
