package azure

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/softkeys"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Store unit tests, against a fake client: Key Vault behaviour the emulator does not reproduce (soft delete,
// asynchronous deletion, purge protection, permissions). ---

func respErr(status int) error {
	return &azcore.ResponseError{StatusCode: status, ErrorCode: http.StatusText(status)}
}

// fakeVault answers each call from a script: the n-th call of a method gets the n-th answer, the last one repeating.
type fakeVault struct {
	calls      []string
	get        []error
	set        []error
	del        []error
	delLevel   string
	getDeleted []error
	delLevelGD string
	purge      []error
}

func next(answers []error, n int) error {
	if len(answers) == 0 {
		return nil
	}
	if n >= len(answers) {
		return answers[len(answers)-1]
	}
	return answers[n]
}

func (f *fakeVault) count(call string) int {
	n := 0
	for _, c := range f.calls {
		if c == call {
			n++
		}
	}
	return n
}

func (f *fakeVault) GetSecret(_ context.Context, _ string, _ string, _ *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	err := next(f.get, f.count("Get"))
	f.calls = append(f.calls, "Get")
	return azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: to.Ptr(`{"key":"cGVt"}`)}}, err
}

func (f *fakeVault) SetSecret(_ context.Context, _ string, _ azsecrets.SetSecretParameters, _ *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	err := next(f.set, f.count("Set"))
	f.calls = append(f.calls, "Set")
	return azsecrets.SetSecretResponse{}, err
}

func (f *fakeVault) DeleteSecret(_ context.Context, _ string, _ *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	err := next(f.del, f.count("Delete"))
	f.calls = append(f.calls, "Delete")
	return azsecrets.DeleteSecretResponse{DeletedSecret: azsecrets.DeletedSecret{Attributes: &azsecrets.SecretAttributes{RecoveryLevel: to.Ptr(f.delLevel)}}}, err
}

func (f *fakeVault) GetDeletedSecret(_ context.Context, _ string, _ *azsecrets.GetDeletedSecretOptions) (azsecrets.GetDeletedSecretResponse, error) {
	err := next(f.getDeleted, f.count("GetDeleted"))
	f.calls = append(f.calls, "GetDeleted")
	level := f.delLevelGD
	if level == "" {
		level = f.delLevel
	}
	return azsecrets.GetDeletedSecretResponse{DeletedSecret: azsecrets.DeletedSecret{Attributes: &azsecrets.SecretAttributes{RecoveryLevel: to.Ptr(level)}}}, err
}

func (f *fakeVault) PurgeDeletedSecret(_ context.Context, _ string, _ *azsecrets.PurgeDeletedSecretOptions) (azsecrets.PurgeDeletedSecretResponse, error) {
	err := next(f.purge, f.count("Purge"))
	f.calls = append(f.calls, "Purge")
	return azsecrets.PurgeDeletedSecretResponse{}, err
}

func newFakeStore(f *fakeVault) *kvSecretsStore {
	return &kvSecretsStore{cli: f, logger: logrus.New().WithField("test", "store"), wait: 200 * time.Millisecond, poll: time.Millisecond}
}

const softDelete = "Recoverable+Purgeable"

// Destroy deletes the secret, waits until Key Vault lists it as deleted, then purges it (N1 D6).
func TestKVSecretsDeleteWaitsForTheDeletionThenPurges(t *testing.T) {
	fake := &fakeVault{delLevel: softDelete, getDeleted: []error{respErr(404), respErr(404), nil}}

	require.NoError(t, newFakeStore(fake).Delete(context.Background(), "obj"))
	assert.Equal(t, []string{"Delete", "GetDeleted", "GetDeleted", "GetDeleted", "Purge"}, fake.calls)
}

// A purge refused because the deletion is still in progress is retried.
func TestKVSecretsDeleteRetriesAPurgeInConflict(t *testing.T) {
	fake := &fakeVault{delLevel: softDelete, purge: []error{respErr(409), nil}}

	require.NoError(t, newFakeStore(fake).Delete(context.Background(), "obj"))
	assert.Equal(t, 2, fake.count("Purge"))
}

// A deletion that does not complete in time fails Destroy, which can be retried.
func TestKVSecretsDeleteFailsWhenTheDeletionDoesNotComplete(t *testing.T) {
	fake := &fakeVault{delLevel: softDelete, getDeleted: []error{respErr(404)}}

	err := newFakeStore(fake).Delete(context.Background(), "obj")
	require.Error(t, err)
	assert.NotErrorIs(t, err, softkeys.ErrNotFound)
	assert.Zero(t, fake.count("Purge"))
}

// A secret already soft-deleted (by the pre-N1 DeleteKey, or a Destroy whose purge failed) is only purged.
func TestKVSecretsDeletePurgesASoftDeletedSecret(t *testing.T) {
	fake := &fakeVault{del: []error{respErr(404)}, delLevelGD: softDelete}

	require.NoError(t, newFakeStore(fake).Delete(context.Background(), "obj"))
	assert.Equal(t, []string{"Delete", "GetDeleted", "Purge"}, fake.calls)
}

// Neither an active nor a deleted secret: not found (N1 D13), and nothing else is called.
func TestKVSecretsDeleteReportsNotFound(t *testing.T) {
	fake := &fakeVault{del: []error{respErr(404)}, getDeleted: []error{respErr(404)}}

	assert.ErrorIs(t, newFakeStore(fake).Delete(context.Background(), "obj"), softkeys.ErrNotFound)
	assert.Equal(t, []string{"Delete", "GetDeleted"}, fake.calls)
}

// With purge protection the recovery level is not purgeable: Destroy soft-deletes and succeeds, the material being
// inaccessible until the retention period ends (N1 table).
func TestKVSecretsDeleteWithPurgeProtectionSucceedsWithoutPurging(t *testing.T) {
	for _, level := range []string{"Recoverable", "Recoverable+ProtectedSubscription", "CustomizedRecoverable"} {
		fake := &fakeVault{delLevel: level}

		require.NoError(t, newFakeStore(fake).Delete(context.Background(), "obj"), level)
		assert.Zero(t, fake.count("Purge"), level)
	}
}

// Without soft delete the deletion is final: there is no deleted secret to wait for nor to purge.
func TestKVSecretsDeleteWithoutSoftDeleteIsFinal(t *testing.T) {
	fake := &fakeVault{delLevel: "Purgeable", getDeleted: []error{respErr(404)}}

	require.NoError(t, newFakeStore(fake).Delete(context.Background(), "obj"))
	assert.Zero(t, fake.count("Purge"))
}

// A deleted secret that Key Vault lists without a recovery level is still purged: only a level that says so skips the
// purge.
func TestKVSecretsDeletePurgesWhenTheRecoveryLevelIsMissing(t *testing.T) {
	fake := &fakeVault{}

	require.NoError(t, newFakeStore(fake).Delete(context.Background(), "obj"))
	assert.Equal(t, 1, fake.count("Purge"))
}

// A refused purge is a misconfiguration: Destroy fails and names the missing permission. A refused delete fails too.
func TestKVSecretsDeleteFailsWithoutPermissions(t *testing.T) {
	fake := &fakeVault{delLevel: softDelete, purge: []error{respErr(403)}}
	err := newFakeStore(fake).Delete(context.Background(), "obj")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "needs the purge secret permission")
	assert.NotErrorIs(t, err, softkeys.ErrNotFound)

	fake = &fakeVault{del: []error{respErr(403)}}
	err = newFakeStore(fake).Delete(context.Background(), "obj")
	require.Error(t, err)
	assert.NotErrorIs(t, err, softkeys.ErrNotFound)
	assert.Zero(t, fake.count("Purge"))
}

// SetSecret on a taken name adds a version, so Put checks first that the name is neither active nor deleted.
func TestKVSecretsPutNeverWritesOverATakenName(t *testing.T) {
	active := &fakeVault{get: []error{nil}}
	_, err := newFakeStore(active).Put(context.Background(), "obj", []byte("pem"))
	assert.Error(t, err)
	assert.Zero(t, active.count("Set"))

	deleted := &fakeVault{get: []error{respErr(404)}, getDeleted: []error{nil}}
	_, err = newFakeStore(deleted).Put(context.Background(), "obj", []byte("pem"))
	assert.Error(t, err)
	assert.Zero(t, deleted.count("Set"))

	free := &fakeVault{get: []error{respErr(404)}, getDeleted: []error{respErr(404)}}
	ref, err := newFakeStore(free).Put(context.Background(), "obj", []byte("pem"))
	require.NoError(t, err)
	assert.Equal(t, "obj", ref)
	assert.Equal(t, 1, free.count("Set"))
}

// Names follow the Key Vault rule (1 to 127 letters, digits and dashes), so a name or reference never reaches another
// path of the vault.
func TestKVSecretsNamesAreKeyVaultSecretNames(t *testing.T) {
	for _, name := range []string{"", "a.b", "a/b", "../x", "a b", "a?b", strings.Repeat("a", 128)} {
		fake := &fakeVault{}
		store := newFakeStore(fake)
		_, err := store.Put(context.Background(), name, []byte("pem"))
		assert.ErrorIs(t, err, ErrInvalidSecretName, "Put %q", name)
		_, err = store.Get(context.Background(), name)
		assert.ErrorIs(t, err, ErrInvalidSecretName, "Get %q", name)
		assert.ErrorIs(t, store.Delete(context.Background(), name), ErrInvalidSecretName, "Delete %q", name)
		assert.Empty(t, fake.calls, "%q", name)
	}
	_, err := newFakeStore(&fakeVault{}).Get(context.Background(), "6f1c2a0e-9b1d-4c1e-8f00-1a2b3c4d5e6f")
	assert.NoError(t, err)
}

func TestKVSecretsGetReportsNotFound(t *testing.T) {
	_, err := newFakeStore(&fakeVault{get: []error{respErr(404)}}).Get(context.Background(), "obj")
	assert.ErrorIs(t, err, softkeys.ErrNotFound)

	_, err = newFakeStore(&fakeVault{get: []error{respErr(403)}}).Get(context.Background(), "obj")
	require.Error(t, err)
	assert.NotErrorIs(t, err, softkeys.ErrNotFound)
}

// --- Integration tests, against the floci-az emulator. ---

type kvsFixture struct {
	cli    *azsecrets.Client
	engine cryptoengines.Backend
	legacy cryptoengines.CryptoEngine
}

func TestAzureKeyVaultSecretsStore(t *testing.T) {
	_, engine, err := prepareKeyVaultSecretsCryptoEngine(t)
	require.NoError(t, err)
	backend, ok := engine.(cryptoengines.Backend)
	require.True(t, ok, "the Azure Key Vault Secrets engine implements Backend natively")
	f := &kvsFixture{cli: engine.(*AzureKeyVaultSecretsCryptoEngine).secretsCli, engine: backend, legacy: engine}

	for _, tt := range []struct {
		name string
		fn   func(t *testing.T, f *kvsFixture)
	}{
		{"GenerateStoresOneSecretNamedAfterTheObjectID", testKVSGenerateStoresOneSecretNamedAfterTheObjectID},
		{"ImportStoresOneSecretNamedAfterTheObjectID", testKVSImportStoresOneSecretNamedAfterTheObjectID},
		{"KeysWrittenByTheNativeBackendLoadThroughTheOldMethods", testKVSNativeKeysLoadThroughTheOldMethods},
		{"DestroyLeavesNothingToRecover", testKVSDestroyLeavesNothingToRecover},
		{"LegacyKeyThroughTheNativeBackend", testKVSLegacyKeyThroughTheNativeBackend},
		{"SoftDeletedLegacyKeyIsPurged", testKVSSoftDeletedLegacyKeyIsPurged},
		{"GenerateNeverOverwritesASecret", testKVSGenerateNeverOverwritesASecret},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, purgeAll(f.cli))
			tt.fn(t, f)
		})
	}
}

// After Generate the vault holds exactly one secret for the key, named after the object id, with the value format of
// the pre-N1 engine; the reference is that name (N1, "No rename" and D5).
func testKVSGenerateStoresOneSecretNamedAfterTheObjectID(t *testing.T, f *kvsFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "6f1c2a0e-obj", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	assert.Equal(t, "6f1c2a0e-obj", h.Ref().EngineKeyID)
	f.requireOnlySecret(t, "6f1c2a0e-obj", h.(cryptoengines.Signer).Public())
}

func testKVSImportStoresOneSecretNamedAfterTheObjectID(t *testing.T, f *kvsFixture) {
	key := generateTestECDSA(t)

	h, err := f.engine.Import(context.Background(), cryptoengines.ImportSpec{ID: "obj-import", ObjectType: kmip.PrivateKey, Private: key})
	require.NoError(t, err)

	assert.Equal(t, "obj-import", h.Ref().EngineKeyID)
	f.requireOnlySecret(t, "obj-import", key.Public())
}

// A KMS rolled back across N1 reads the keys the native backend wrote.
func testKVSNativeKeysLoadThroughTheOldMethods(t *testing.T, f *kvsFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-rollback", ObjectType: kmip.PrivateKey, Algorithm: kmip.RSA, Length: 2048})
	require.NoError(t, err)

	signer, err := f.legacy.GetPrivateKeyByID(context.Background(), h.Ref().EngineKeyID)
	require.NoError(t, err)
	assert.Equal(t, h.(cryptoengines.Signer).Public(), signer.Public())
}

// Destroy deletes and purges the secret: it is neither active nor recoverable (N1 D6).
func testKVSDestroyLeavesNothingToRecover(t *testing.T, f *kvsFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-destroy", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), h.Ref()))

	f.requireGone(t, "obj-destroy")
}

// A key written by the engine before N1, named after its digest, loads, signs and is destroyed for good through the
// native Backend with its digest as reference (N1 D4).
func testKVSLegacyKeyThroughTheNativeBackend(t *testing.T, f *kvsFixture) {
	digest, _, err := f.legacy.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)

	ref := cryptoengines.KeyRef{ID: "obj-legacy", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	h, err := f.engine.Load(context.Background(), ref)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("lamassu"))
	_, err = h.(cryptoengines.Signer).Sign(rand.Reader, sum[:], nil)
	require.NoError(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), ref))
	f.requireGone(t, digest)
}

// The pre-N1 DeleteKey only soft-deleted the secret. Such a key no longer loads, and Destroy purges it (N1 D6, D13).
func testKVSSoftDeletedLegacyKeyIsPurged(t *testing.T, f *kvsFixture) {
	digest, _, err := f.legacy.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)
	require.NoError(t, f.legacy.DeleteKey(context.Background(), digest))

	ref := cryptoengines.KeyRef{ID: "obj-soft-deleted", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	_, err = f.engine.Load(context.Background(), ref)
	require.Error(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), ref))
	f.requireGone(t, digest)
}

// Generate never adds a version to a taken name.
func testKVSGenerateNeverOverwritesASecret(t *testing.T, f *kvsFixture) {
	_, err := f.cli.SetSecret(context.Background(), "obj-taken", azsecrets.SetSecretParameters{Value: to.Ptr(`{"key":"not a key"}`)}, nil)
	require.NoError(t, err)

	_, err = f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-taken", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	assert.Error(t, err)

	secret, err := f.cli.GetSecret(context.Background(), "obj-taken", "", nil)
	require.NoError(t, err)
	assert.Equal(t, `{"key":"not a key"}`, *secret.Value)
	versions := 0
	pager := f.cli.NewListSecretPropertiesVersionsPager("obj-taken", nil)
	for pager.More() {
		page, err := pager.NextPage(context.Background())
		require.NoError(t, err)
		versions += len(page.Value)
	}
	assert.Equal(t, 1, versions)
}

// requireOnlySecret checks that name is the only secret, and the pre-N1 value format: {"key": base64(PEM PKCS#8)}
// holding the key of public.
func (f *kvsFixture) requireOnlySecret(t *testing.T, name string, public crypto.PublicKey) {
	t.Helper()
	var names []string
	pager := f.cli.NewListSecretPropertiesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(context.Background())
		require.NoError(t, err)
		for _, s := range page.Value {
			names = append(names, s.ID.Name())
		}
	}
	assert.Equal(t, []string{name}, names)

	secret, err := f.cli.GetSecret(context.Background(), name, "", nil)
	require.NoError(t, err)
	var data map[string]string
	require.NoError(t, json.Unmarshal([]byte(*secret.Value), &data))
	require.Len(t, data, 1)
	pemBytes, err := base64.StdEncoding.DecodeString(data["key"])
	require.NoError(t, err)
	block, _ := pem.Decode(pemBytes)
	require.NotNil(t, block)
	assert.Equal(t, "PRIVATE KEY", block.Type)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	assert.True(t, public.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.(crypto.Signer).Public()))
}

// requireGone checks that the secret is neither active nor deleted-and-recoverable.
func (f *kvsFixture) requireGone(t *testing.T, name string) {
	t.Helper()
	_, err := f.cli.GetSecret(context.Background(), name, "", nil)
	assert.True(t, isStatus(err, http.StatusNotFound), "secret %s is not active: %v", name, err)
	_, err = f.cli.GetDeletedSecret(context.Background(), name, nil)
	assert.True(t, isStatus(err, http.StatusNotFound), "secret %s is not recoverable: %v", name, err)
}

// purgeAll removes every active and deleted secret, so each test starts from an empty vault.
func purgeAll(cli *azsecrets.Client) error {
	if err := beforeTestCleanup(cli); err != nil {
		return err
	}
	pager := cli.NewListDeletedSecretPropertiesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(context.Background())
		if err != nil {
			return err
		}
		for _, s := range page.Value {
			if _, err := cli.PurgeDeletedSecret(context.Background(), s.ID.Name(), nil); err != nil && !isStatus(err, http.StatusNotFound) {
				return err
			}
		}
	}
	return nil
}

func generateTestECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}
