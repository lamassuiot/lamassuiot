package filesystem

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// After Generate the directory holds exactly one file for the key, named after the object id, readable only by its
// owner; the reference is that file name (N1, "No rename").
func TestGenerateStoresOneFileNamedAfterTheObjectID(t *testing.T) {
	dir, engine := setup(t)

	h, err := engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "6f1c2a0e-obj", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	assert.Equal(t, "6f1c2a0e-obj", h.Ref().EngineKeyID)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "6f1c2a0e-obj", entries[0].Name())
	info, err := entries[0].Info()
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestImportStoresOneFileNamedAfterTheObjectID(t *testing.T) {
	dir, engine := setup(t)
	key := generateTestECDSA(t)

	h, err := engine.Import(context.Background(), cryptoengines.ImportSpec{ID: "obj-import", ObjectType: kmip.PrivateKey, Private: key})
	require.NoError(t, err)

	assert.Equal(t, "obj-import", h.Ref().EngineKeyID)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "obj-import", entries[0].Name())
}

// A key written by the engine before N1, named after its digest, loads, signs and is destroyed through the native
// Backend with its digest as reference (N1 D4).
func TestLegacyKeyThroughTheNativeBackend(t *testing.T) {
	dir, engine := setup(t)
	digest, _, err := engine.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)

	ref := cryptoengines.KeyRef{ID: "obj-legacy", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	h, err := engine.Load(context.Background(), ref)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("lamassu"))
	_, err = h.(cryptoengines.Signer).Sign(rand.Reader, sum[:], nil)
	require.NoError(t, err)

	require.NoError(t, engine.Destroy(context.Background(), ref))
	_, err = os.Stat(filepath.Join(dir, digest))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// The store never leaves its directory: a reference that climbs out of it, an absolute one, or a symlink that points
// outside neither loads nor destroys anything.
func TestReferencesStayInsideTheStorageDirectory(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("not a key"), 0600))

	dir, engine := setup(t)
	require.NoError(t, os.Symlink(victim, filepath.Join(dir, "link")))

	for _, engineKeyID := range []string{"../" + filepath.Base(outside) + "/victim", victim, "link", "sub/../../victim", ".", ""} {
		ref := cryptoengines.KeyRef{ID: "obj", EngineKeyID: engineKeyID, ObjectType: kmip.PrivateKey}
		_, err := engine.Load(context.Background(), ref)
		assert.Error(t, err, "Load %q", engineKeyID)
		_ = engine.Destroy(context.Background(), ref)
	}

	_, err := os.Stat(victim)
	assert.NoError(t, err, "nothing outside the storage directory is removed")
}

// A Generate whose object id is not a plain file name is refused before anything is written.
func TestGenerateRefusesIDsThatAreNotFileNames(t *testing.T) {
	dir, engine := setup(t)

	for _, id := range []string{"../escape", "a/b", ".", ".."} {
		_, err := engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
		assert.Error(t, err, "Generate %q", id)
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
	_, err = os.Stat(filepath.Join(filepath.Dir(dir), "escape"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func generateTestECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// Destroy fails when the file is there but cannot be removed, so a key with live material is never marked destroyed
// (N1 D13).
func TestDestroyFailsWhenTheFileCannotBeRemoved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes files from read-only directories")
	}
	dir, engine := setup(t)
	h, err := engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-ro", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)
	require.NoError(t, os.Chmod(dir, 0500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })

	assert.Error(t, engine.Destroy(context.Background(), h.Ref()))
	_, err = engine.Load(context.Background(), h.Ref())
	assert.NoError(t, err)
}
