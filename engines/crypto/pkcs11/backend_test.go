//go:build !windows

package pkcs11

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPKCS11NativeBackend(t *testing.T) {
	beforeEach, err := setup(t)
	require.NoError(t, err)

	for _, tt := range []struct {
		name string
		fn   func(t *testing.T, e *pkcs11EngineContext)
	}{
		{"GenerateNamesBothObjectsAfterTheObjectID", testGenerateNamesBothObjectsAfterTheObjectID},
		{"ImportNamesBothObjectsAfterTheObjectID", testImportNamesBothObjectsAfterTheObjectID},
		{"NativeKeysLoadThroughTheOldMethods", testNativeKeysLoadThroughTheOldMethods},
		{"GenerateNeverReusesAnID", testGenerateNeverReusesAnID},
		{"DestroyLeavesNoObject", testDestroyLeavesNoObject},
		{"LegacyKeyThroughTheNativeBackend", testLegacyKeyThroughTheNativeBackend},
		{"KeyReachableOnlyByItsCKAIDIsDestroyedForReal", testKeyReachableOnlyByItsCKAIDIsDestroyedForReal},
		{"DestroyOfAKeyWithoutCKAIDKeepsOtherPublicObjects", testDestroyOfAKeyWithoutCKAIDKeepsOtherPublicObjects},
		{"DestroyFindsThePublicObjectByItsLabelToo", testDestroyFindsThePublicObjectByItsLabelToo},
	} {
		t.Run(tt.name, func(t *testing.T) {
			engine, err := beforeEach()
			require.NoError(t, err)
			e, ok := engine.(*pkcs11EngineContext)
			require.True(t, ok)
			tt.fn(t, e)
		})
	}
}

// Generate sets CKA_ID and CKA_LABEL of the private and public objects to the object id at creation time: one object of
// each class, no rename, and the reference is the id (N1 D9, "No rename").
func testGenerateNamesBothObjectsAfterTheObjectID(t *testing.T, e *pkcs11EngineContext) {
	for _, spec := range []cryptoengines.GenerateSpec{
		{ID: "0193f2a0-7c1e-7d4a-9b1e-000000000001", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256},
		{ID: "0193f2a0-7c1e-7d4a-9b1e-000000000002", ObjectType: kmip.PrivateKey, Algorithm: kmip.RSA, Length: 2048},
	} {
		h, err := e.Generate(context.Background(), spec)
		require.NoError(t, err, spec.Algorithm)

		assert.Equal(t, spec.ID, h.Ref().EngineKeyID)
		requireNamedPair(t, e, spec.ID)
	}
}

func testImportNamesBothObjectsAfterTheObjectID(t *testing.T, e *pkcs11EngineContext) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for id, key := range map[string]any{"0193f2a0-7c1e-7d4a-9b1e-00000000000a": ecKey, "0193f2a0-7c1e-7d4a-9b1e-00000000000b": rsaKey} {
		h, err := e.Import(context.Background(), cryptoengines.ImportSpec{ID: id, ObjectType: kmip.PrivateKey, Private: key})
		require.NoError(t, err, id)

		assert.Equal(t, id, h.Ref().EngineKeyID)
		requireNamedPair(t, e, id)
		sum := sha256.Sum256([]byte("lamassu"))
		_, err = h.(cryptoengines.Signer).Sign(rand.Reader, sum[:], crypto.SHA256)
		require.NoError(t, err)
	}
}

// A KMS rolled back across N2 finds the keys the native backend wrote: their label is the reference.
func testNativeKeysLoadThroughTheOldMethods(t *testing.T, e *pkcs11EngineContext) {
	h, err := e.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "0193f2a0-7c1e-7d4a-9b1e-000000000003", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	signer, err := e.GetPrivateKeyByID(context.Background(), h.Ref().EngineKeyID)
	require.NoError(t, err)
	assert.Equal(t, h.(cryptoengines.Signer).Public(), signer.Public())
}

// A second Generate or Import with an id already on the token fails and adds no object.
func testGenerateNeverReusesAnID(t *testing.T, e *pkcs11EngineContext) {
	id := "0193f2a0-7c1e-7d4a-9b1e-000000000004"
	_, err := e.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	_, err = e.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	assert.Error(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = e.Import(context.Background(), cryptoengines.ImportSpec{ID: id, ObjectType: kmip.PrivateKey, Private: key})
	assert.Error(t, err)

	requireNamedPair(t, e, id)
}

// Destroy removes the private and public objects: nothing with the key's CKA_ID or CKA_LABEL is left (N1 D6).
func testDestroyLeavesNoObject(t *testing.T, e *pkcs11EngineContext) {
	id := "0193f2a0-7c1e-7d4a-9b1e-000000000005"
	h, err := e.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.RSA, Length: 2048})
	require.NoError(t, err)

	require.NoError(t, e.Destroy(context.Background(), h.Ref()))

	requireNoObject(t, e, pkcs11.CKA_ID, id)
	requireNoObject(t, e, pkcs11.CKA_LABEL, id)
}

// A key generated by the engine before N2 (labelled with its digest, its CKA_ID left to the token) loads, signs and is
// destroyed for good through the native Backend with its digest as reference (N1 D4).
func testLegacyKeyThroughTheNativeBackend(t *testing.T, e *pkcs11EngineContext) {
	digest, _, err := e.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)
	ckaID := ckaIDOfLabel(t, e, digest)

	ref := cryptoengines.KeyRef{ID: "obj-legacy", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	h, err := e.Load(context.Background(), ref)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("lamassu"))
	_, err = h.(cryptoengines.Signer).Sign(rand.Reader, sum[:], crypto.SHA256)
	require.NoError(t, err)

	require.NoError(t, e.Destroy(context.Background(), ref))
	requireNoObject(t, e, pkcs11.CKA_LABEL, digest)
	requireNoObject(t, e, pkcs11.CKA_ID, ckaID)
}

// A key whose label is not its reference is found by CKA_ID, as Load finds it, and destroyed for real rather than
// reported missing (N1 D13).
func testKeyReachableOnlyByItsCKAIDIsDestroyedForReal(t *testing.T, e *pkcs11EngineContext) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	session := openTestSession(t, e)
	_, _, err = e.createECDSAObjects(session, key, []byte("only-by-cka-id"), []byte("another-label"))
	require.NoError(t, err)

	ref := cryptoengines.KeyRef{ID: "obj-by-id", EngineKeyID: "only-by-cka-id", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	_, err = e.Load(context.Background(), ref)
	require.NoError(t, err)

	require.NoError(t, e.Destroy(context.Background(), ref))
	requireNoObject(t, e, pkcs11.CKA_ID, "only-by-cka-id")
	requireNoObject(t, e, pkcs11.CKA_LABEL, "another-label")
}

// A private object with an empty CKA_ID has no public objects of its own to find: Destroy removes it and leaves the
// public objects of other keys with an empty CKA_ID alone.
func testDestroyOfAKeyWithoutCKAIDKeepsOtherPublicObjects(t *testing.T, e *pkcs11EngineContext) {
	session := openTestSession(t, e)
	for _, label := range []string{"no-id-target", "no-id-bystander"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		_, pubErr, err := e.createECDSAObjects(session, key, []byte{}, []byte(label))
		require.NoError(t, err)
		if pubErr != nil {
			t.Skipf("the token refuses public key objects: %s", pubErr)
		}
	}

	ref := cryptoengines.KeyRef{ID: "obj-no-id", EngineKeyID: "no-id-target", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	require.NoError(t, e.Destroy(context.Background(), ref))

	assert.Zero(t, countObjects(t, e, pkcs11.CKO_PRIVATE_KEY, pkcs11.CKA_LABEL, "no-id-target"))
	assert.Equal(t, 1, countObjects(t, e, pkcs11.CKO_PRIVATE_KEY, pkcs11.CKA_LABEL, "no-id-bystander"))
	assert.Equal(t, 1, countObjects(t, e, pkcs11.CKO_PUBLIC_KEY, pkcs11.CKA_LABEL, "no-id-bystander"))
}

// A legacy key whose rename set CKA_LABEL on both halves but CKA_ID only on the private one: Destroy also finds the
// public object labelled with the reference and leaves no orphan.
func testDestroyFindsThePublicObjectByItsLabelToo(t *testing.T, e *pkcs11EngineContext) {
	session := openTestSession(t, e)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, pubErr, err := e.createECDSAObjects(session, key, []byte("split-private-id"), []byte("split-label"))
	require.NoError(t, err)
	if pubErr != nil {
		t.Skipf("the token refuses public key objects: %s", pubErr)
	}
	publics, err := findAllObjects(*e.lowApi, session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, []byte("split-label")),
	})
	require.NoError(t, err)
	require.Len(t, publics, 1)
	require.NoError(t, e.lowApi.SetAttributeValue(session, publics[0], []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_ID, []byte("split-public-id"))}))

	ref := cryptoengines.KeyRef{ID: "obj-split", EngineKeyID: "split-label", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	require.NoError(t, e.Destroy(context.Background(), ref))

	requireNoObject(t, e, pkcs11.CKA_LABEL, "split-label")
	requireNoObject(t, e, pkcs11.CKA_ID, "split-public-id")
}

// requireNamedPair checks that exactly one private and one public object carry CKA_ID = CKA_LABEL = id.
func requireNamedPair(t *testing.T, e *pkcs11EngineContext, id string) {
	t.Helper()
	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
		assert.Equal(t, 1, countObjects(t, e, class, pkcs11.CKA_ID, id), "%s objects with CKA_ID %s", pkcs11ClassName(class), id)
		assert.Equal(t, 1, countObjects(t, e, class, pkcs11.CKA_LABEL, id), "%s objects with CKA_LABEL %s", pkcs11ClassName(class), id)
	}
}

func requireNoObject(t *testing.T, e *pkcs11EngineContext, attr uint, value string) {
	t.Helper()
	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
		assert.Zero(t, countObjects(t, e, class, attr, value), "%s objects with %s %s", pkcs11ClassName(class), pkcs11AttributeName(attr), value)
	}
}

func openTestSession(t *testing.T, e *pkcs11EngineContext) pkcs11.SessionHandle {
	t.Helper()
	session, err := e.lowApi.OpenSession(e.slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	require.NoError(t, err)
	t.Cleanup(func() { _ = e.lowApi.CloseSession(session) })
	if err := e.lowApi.Login(session, pkcs11.CKU_USER, e.config.Pin); err != nil && err != pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
		require.NoError(t, err)
	}
	return session
}

func countObjects(t *testing.T, e *pkcs11EngineContext, class, attr uint, value string) int {
	t.Helper()
	session := openTestSession(t, e)
	require.NoError(t, e.lowApi.FindObjectsInit(session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(attr, []byte(value)),
	}))
	defer func() { _ = e.lowApi.FindObjectsFinal(session) }()
	handles, _, err := e.lowApi.FindObjects(session, 100)
	require.NoError(t, err)
	return len(handles)
}

func ckaIDOfLabel(t *testing.T, e *pkcs11EngineContext, label string) string {
	t.Helper()
	session := openTestSession(t, e)
	handle, err := findKeyWithAttributes(*e.lowApi, session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, []byte(label)),
	})
	require.NoError(t, err)
	attrs, err := e.lowApi.GetAttributeValue(session, *handle, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_ID, nil)})
	require.NoError(t, err)
	return string(attrs[0].Value)
}
