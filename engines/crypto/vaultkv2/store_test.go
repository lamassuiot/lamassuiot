package vaultkv2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	vconfig "github.com/lamassuiot/lamassuiot/v4/engines/crypto/vaultkv2/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vaultFixture is a running Vault, a native engine logged in with the default AppRole, and a root client to look at
// the mount from outside the engine.
type vaultFixture struct {
	conf       vconfig.HashicorpVaultSDK
	rootToken  string
	beforeEach func() error
	root       *api.Client
	engine     cryptoengines.Backend
	legacy     cryptoengines.CryptoEngine
}

func TestVaultKV2Store(t *testing.T) {
	beforeEach, conf, rootToken, err := runVault(t)
	require.NoError(t, err)

	rootConf := api.DefaultConfig()
	rootConf.Address = fmt.Sprintf("http://%s:%d", conf.Hostname, conf.Port)
	root, err := api.NewClient(rootConf)
	require.NoError(t, err)
	root.SetToken(rootToken)

	engine, err := newTestEngine(*conf)
	require.NoError(t, err)
	backend, ok := engine.(cryptoengines.Backend)
	require.True(t, ok, "the Vault KV2 engine implements Backend natively")

	f := &vaultFixture{conf: *conf, rootToken: rootToken, beforeEach: beforeEach, root: root, engine: backend, legacy: engine}

	for _, tt := range []struct {
		name string
		fn   func(t *testing.T, f *vaultFixture)
	}{
		{"GenerateStoresOneSecretNamedAfterTheObjectID", testGenerateStoresOneSecretNamedAfterTheObjectID},
		{"ImportStoresOneSecretNamedAfterTheObjectID", testImportStoresOneSecretNamedAfterTheObjectID},
		{"KeysWrittenByTheNativeBackendLoadThroughTheOldMethods", testNativeKeysLoadThroughTheOldMethods},
		{"DestroyLeavesNoVersionNorMetadata", testDestroyLeavesNoVersionNorMetadata},
		{"LegacyKeyThroughTheNativeBackend", testLegacyKeyThroughTheNativeBackend},
		{"SoftDeletedLegacyKeyIsDestroyedForGood", testSoftDeletedLegacyKeyIsDestroyedForGood},
		{"GenerateNeverOverwritesASecret", testGenerateNeverOverwritesASecret},
		{"NamesAreOneSecretPathSegment", testNamesAreOneSecretPathSegment},
		{"DestroyWithoutDeleteOnMetadataFails", testDestroyWithoutDeleteOnMetadataFails},
		{"DestroyFailsWhenTheMountIsGone", testDestroyFailsWhenTheMountIsGone},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, f.beforeEach())
			tt.fn(t, f)
		})
	}
}

// After Generate the mount holds exactly one secret for the key, named after the object id, with the value format of
// the pre-N1 engine; the reference is that path (N1, "No rename" and D5).
func testGenerateStoresOneSecretNamedAfterTheObjectID(t *testing.T, f *vaultFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "6f1c2a0e-obj", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	assert.Equal(t, "6f1c2a0e-obj", h.Ref().EngineKeyID)
	assert.Equal(t, []string{"6f1c2a0e-obj"}, f.secretNames(t))
	f.requireStoredKey(t, "6f1c2a0e-obj", h.(cryptoengines.Signer).Public())
}

func testImportStoresOneSecretNamedAfterTheObjectID(t *testing.T, f *vaultFixture) {
	key := generateTestECDSA(t)

	h, err := f.engine.Import(context.Background(), cryptoengines.ImportSpec{ID: "obj-import", ObjectType: kmip.PrivateKey, Private: key})
	require.NoError(t, err)

	assert.Equal(t, "obj-import", h.Ref().EngineKeyID)
	assert.Equal(t, []string{"obj-import"}, f.secretNames(t))
	f.requireStoredKey(t, "obj-import", key.Public())
}

// A KMS rolled back across N1 reads the keys the native backend wrote.
func testNativeKeysLoadThroughTheOldMethods(t *testing.T, f *vaultFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-rollback", ObjectType: kmip.PrivateKey, Algorithm: kmip.RSA, Length: 2048})
	require.NoError(t, err)

	signer, err := f.legacy.GetPrivateKeyByID(context.Background(), h.Ref().EngineKeyID)
	require.NoError(t, err)
	assert.Equal(t, h.(cryptoengines.Signer).Public(), signer.Public())
}

// Destroy removes every version and the metadata, so nothing is left to undelete (N1 D6).
func testDestroyLeavesNoVersionNorMetadata(t *testing.T, f *vaultFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-destroy", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), h.Ref()))

	f.requireNoMetadata(t, "obj-destroy")
}

// A key written by the engine before N1, named after its digest, loads, signs and is destroyed for good through the
// native Backend with its digest as reference (N1 D4).
func testLegacyKeyThroughTheNativeBackend(t *testing.T, f *vaultFixture) {
	digest, _, err := f.legacy.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)

	ref := cryptoengines.KeyRef{ID: "obj-legacy", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	h, err := f.engine.Load(context.Background(), ref)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("lamassu"))
	_, err = h.(cryptoengines.Signer).Sign(rand.Reader, sum[:], nil)
	require.NoError(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), ref))
	f.requireNoMetadata(t, digest)
}

// The pre-N1 DeleteKey only soft-deleted the latest version. Such a key no longer loads, and Destroy still removes the
// versions left behind (N1 D6, D13).
func testSoftDeletedLegacyKeyIsDestroyedForGood(t *testing.T, f *vaultFixture) {
	digest, _, err := f.legacy.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)
	require.NoError(t, f.legacy.DeleteKey(context.Background(), digest))

	ref := cryptoengines.KeyRef{ID: "obj-soft-deleted", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	_, err = f.engine.Load(context.Background(), ref)
	require.Error(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), ref))
	f.requireNoMetadata(t, digest)
}

// Generate writes with check-and-set 0: a path that already holds a secret, even one whose versions are all deleted,
// is never overwritten, also when the policy allows updates.
func testGenerateNeverOverwritesASecret(t *testing.T, f *vaultFixture) {
	engine := f.appRoleEngine(t, "with-update", fmt.Sprintf(`
	path "%[1]s/*" { capabilities = [ "read", "create", "update", "delete", "list" ] }
	path "sys/mounts" { capabilities = [ "read" ] }
	`, f.conf.MountPath))
	_, err := f.root.KVv2(f.conf.MountPath).Put(context.Background(), "obj-taken", map[string]any{"key": "not a key"})
	require.NoError(t, err)
	_, err = f.root.KVv2(f.conf.MountPath).Put(context.Background(), "obj-deleted", map[string]any{"key": "not a key"})
	require.NoError(t, err)
	require.NoError(t, f.root.KVv2(f.conf.MountPath).Delete(context.Background(), "obj-deleted"))

	for _, id := range []string{"obj-taken", "obj-deleted"} {
		_, err = engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
		assert.Error(t, err, "Generate %q", id)
	}

	secret, err := f.root.KVv2(f.conf.MountPath).Get(context.Background(), "obj-taken")
	require.NoError(t, err)
	assert.Equal(t, "not a key", secret.Data["key"])
	versions, err := f.root.KVv2(f.conf.MountPath).GetVersionsAsList(context.Background(), "obj-deleted")
	require.NoError(t, err)
	assert.Len(t, versions, 1)
}

// A name is one segment of a secret path: a reference with a slash or a dot segment never reaches another path of the
// mount, nor another mount.
func testNamesAreOneSecretPathSegment(t *testing.T, f *vaultFixture) {
	_, err := f.root.KVv2(f.conf.MountPath).Put(context.Background(), "dir/victim", map[string]any{"key": "not a key"})
	require.NoError(t, err)

	for _, id := range []string{"a/b", "../escape", "/abs", ".", "..", ""} {
		_, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
		assert.Error(t, err, "Generate %q", id)
	}
	for _, engineKeyID := range []string{"dir/victim", "x/../dir/victim", "../" + f.conf.MountPath + "/dir/victim", ".", ""} {
		ref := cryptoengines.KeyRef{ID: "obj", EngineKeyID: engineKeyID, ObjectType: kmip.PrivateKey}
		_, err := f.engine.Load(context.Background(), ref)
		assert.Error(t, err, "Load %q", engineKeyID)
		assert.Error(t, f.engine.Destroy(context.Background(), ref), "Destroy %q", engineKeyID)
	}

	assert.Equal(t, []string{"dir/"}, f.secretNames(t))
	_, err = f.root.KVv2(f.conf.MountPath).Get(context.Background(), "dir/victim")
	assert.NoError(t, err, "the secret under another path is untouched")
}

// Without delete on <mount>/metadata/*, Destroy fails with an error that names the missing permission, and the key
// still loads (N1 D6, C3 D7).
func testDestroyWithoutDeleteOnMetadataFails(t *testing.T, f *vaultFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-kept", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	restricted := f.appRoleEngine(t, "no-metadata-delete", fmt.Sprintf(`
	path "%[1]s/data/*" { capabilities = [ "read", "create" ] }
	path "%[1]s/metadata/*" { capabilities = [ "read", "list" ] }
	path "sys/mounts" { capabilities = [ "read" ] }
	`, f.conf.MountPath))

	err = restricted.Destroy(context.Background(), h.Ref())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "delete on "+f.conf.MountPath+"/metadata/*")

	_, err = f.engine.Load(context.Background(), h.Ref())
	assert.NoError(t, err, "the key is kept as it was")
}

// KV v2 answers a missing secret with success; a 404 only comes when the mount itself is gone (moved or remounted),
// and then the material may live on elsewhere, so Destroy must fail instead of reporting the key destroyed (N1 D13).
func testDestroyFailsWhenTheMountIsGone(t *testing.T, f *vaultFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-unmounted", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)
	require.NoError(t, f.root.Sys().Unmount(f.conf.MountPath))

	assert.Error(t, f.engine.Destroy(context.Background(), h.Ref()))
}

// appRoleEngine builds an engine logged in with a new AppRole that has only policy.
func (f *vaultFixture) appRoleEngine(t *testing.T, role, policy string) cryptoengines.Backend {
	t.Helper()
	require.NoError(t, f.root.Sys().PutPolicy(role, policy))
	_, err := f.root.Logical().Write("auth/approle/role/"+role, map[string]any{"policies": []string{role}})
	require.NoError(t, err)
	roleID, err := f.root.Logical().Read("auth/approle/role/" + role + "/role-id")
	require.NoError(t, err)
	secretID, err := f.root.Logical().Write("auth/approle/role/"+role+"/secret-id", nil)
	require.NoError(t, err)

	conf := f.conf
	conf.RoleID = roleID.Data["role_id"].(string)
	conf.SecretID = config.Password(secretID.Data["secret_id"].(string))
	engine, err := newTestEngine(conf)
	require.NoError(t, err)
	return engine.(cryptoengines.Backend)
}

// secretNames lists the top level of the mount, as the root token sees it.
func (f *vaultFixture) secretNames(t *testing.T) []string {
	t.Helper()
	resp, err := f.root.Logical().List(f.conf.MountPath + "/metadata")
	require.NoError(t, err)
	if resp == nil {
		return nil
	}
	var names []string
	for _, k := range resp.Data["keys"].([]any) {
		names = append(names, k.(string))
	}
	return names
}

// requireStoredKey checks the pre-N1 value format: {"key": base64(PEM PKCS#8)} holding the key of public.
func (f *vaultFixture) requireStoredKey(t *testing.T, name string, public any) {
	t.Helper()
	secret, err := f.root.KVv2(f.conf.MountPath).Get(context.Background(), name)
	require.NoError(t, err)
	require.Len(t, secret.Data, 1)
	b64, ok := secret.Data["key"].(string)
	require.True(t, ok)
	pemBytes, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	block, _ := pem.Decode(pemBytes)
	require.NotNil(t, block)
	assert.Equal(t, "PRIVATE KEY", block.Type)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	assert.True(t, public.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.(interface{ Public() crypto.PublicKey }).Public()))
}

func (f *vaultFixture) requireNoMetadata(t *testing.T, name string) {
	t.Helper()
	metadata, err := f.root.Logical().Read(f.conf.MountPath + "/metadata/" + name)
	require.NoError(t, err)
	assert.Nil(t, metadata, "no version nor metadata is left at %s", name)
}

func generateTestECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}
