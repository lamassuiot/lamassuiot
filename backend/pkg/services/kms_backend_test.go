package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// spyBackendEngine is a CryptoEngine that also implements Backend natively. It records the Backend calls it
// gets and holds software keys named after the SHA-256 of their public key.
type spyBackendEngine struct {
	cryptoengines.CryptoEngine
	keys    map[string]crypto.Signer
	calls   []string
	loads   []cryptoengines.KeyRef
	specIDs []string         // ids the KMS gave in Generate specs
	ops     []kmip.Operation // operations it advertises; nil: Create Key Pair, Register, Sign and Destroy
}

type spyHandle struct {
	ref cryptoengines.KeyRef
	crypto.Signer
}

func (h *spyHandle) Ref() cryptoengines.KeyRef { return h.ref }

func newSpyBackendEngine() *spyBackendEngine {
	return &spyBackendEngine{keys: map[string]crypto.Signer{}}
}

func (e *spyBackendEngine) GetEngineConfig() models.CryptoEngineInfo {
	return models.CryptoEngineInfo{Provider: "spy", Type: models.Golang}
}

func (e *spyBackendEngine) Capabilities() cryptoengines.Capabilities {
	caps := cryptoengines.Capabilities{}
	ops := e.ops
	if ops == nil {
		ops = []kmip.Operation{kmip.OpCreateKeyPair, kmip.OpRegister, kmip.OpSign, kmip.OpDestroy}
	}
	for _, op := range ops {
		caps.Items = append(caps.Items,
			cryptoengines.Capability{Operation: op, Algorithm: kmip.RSA, Lengths: []int{2048}},
			cryptoengines.Capability{Operation: op, Algorithm: kmip.ECDSA, Lengths: []int{256}})
	}
	return caps
}

func (e *spyBackendEngine) hold(objectID string, t kmip.CryptographicAlgorithm, length int, k crypto.Signer) cryptoengines.KeyHandle {
	der, _ := x509.MarshalPKIXPublicKey(k.Public())
	sum := sha256.Sum256(der)
	id := ""
	for _, b := range sum {
		id += string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&0xf])
	}
	e.keys[id] = k
	return &spyHandle{ref: cryptoengines.KeyRef{ID: objectID, EngineKeyID: id, ObjectType: kmip.PrivateKey, Algorithm: t, Length: length}, Signer: k}
}

func (e *spyBackendEngine) Generate(_ context.Context, spec cryptoengines.GenerateSpec) (cryptoengines.KeyHandle, error) {
	e.calls = append(e.calls, "Generate")
	e.specIDs = append(e.specIDs, spec.ID)
	if spec.Algorithm == kmip.RSA {
		k, err := rsa.GenerateKey(rand.Reader, spec.Length)
		if err != nil {
			return nil, err
		}
		return e.hold(spec.ID, kmip.RSA, spec.Length, k), nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return e.hold(spec.ID, kmip.ECDSA, 256, k), nil
}

func (e *spyBackendEngine) Import(_ context.Context, spec cryptoengines.ImportSpec) (cryptoengines.KeyHandle, error) {
	e.calls = append(e.calls, "Import")
	k := spec.Private.(*ecdsa.PrivateKey)
	return e.hold(spec.ID, kmip.ECDSA, 256, k), nil
}

func (e *spyBackendEngine) Load(_ context.Context, ref cryptoengines.KeyRef) (cryptoengines.KeyHandle, error) {
	e.calls = append(e.calls, "Load")
	e.loads = append(e.loads, ref)
	k, ok := e.keys[ref.EngineKeyID]
	if !ok {
		return nil, io.EOF
	}
	return &spyHandle{ref: ref, Signer: k}, nil
}

func (e *spyBackendEngine) Destroy(_ context.Context, ref cryptoengines.KeyRef) error {
	e.calls = append(e.calls, "Destroy")
	delete(e.keys, ref.EngineKeyID)
	return nil
}

var _ cryptoengines.Backend = (*spyBackendEngine)(nil)

func newTestKMS(t *testing.T, engineID string, engine cryptoengines.CryptoEngine) (services.KMSService, *memKMSRepo) {
	t.Helper()
	repo := newMemKMSRepo()
	return newTestKMSWith(t, repo, namedEngine{engineID, engine}), repo
}

func TestCreateKeyGoesThroughBackend(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "spy-1", engine)

	key, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "k"})
	require.NoError(t, err)

	assert.Equal(t, []string{"Generate"}, engine.calls)
	require.Contains(t, engine.keys, key.EngineKeyID)
	pub := parsePublicKeyForTest(t, key.PublicKey)
	assert.True(t, engine.keys[key.EngineKeyID].Public().(*rsa.PublicKey).Equal(pub))
	assert.Equal(t, "spy-1", key.EngineID)
	assert.True(t, key.HasPrivateKey)
}

func TestCreateKeyRejectsUnsupportedSize(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "spy-1", engine)

	_, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "RSA", Size: 1024, Name: "k"})
	assert.EqualError(t, err, "key size 1024 is not supported for key type RSA in engine spy")
	_, err = svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "Ed25519", Size: 256, Name: "k"})
	assert.EqualError(t, err, "key type Ed25519 is not supported in engine spy")
	assert.Empty(t, engine.calls)
}

func TestImportKeyGoesThroughBackend(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "spy-1", engine)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	key, err := svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: priv, Name: "k"})
	require.NoError(t, err)

	assert.Equal(t, []string{"Import"}, engine.calls)
	assert.Equal(t, "ECDSA", key.Algorithm)
	assert.Equal(t, 256, key.Size)
	assert.True(t, priv.PublicKey.Equal(parsePublicKeyForTest(t, key.PublicKey)))
}

// An import is a KMIP Register: the engine must advertise Register for the key, whatever it can generate.
func TestImportKeyChecksRegisterCapability(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	importOnly := newSpyBackendEngine()
	importOnly.ops = []kmip.Operation{kmip.OpRegister, kmip.OpSign}
	svc, _ := newTestKMS(t, "spy-1", importOnly)
	_, err = svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: priv, Name: "k"})
	require.NoError(t, err)
	assert.Equal(t, []string{"Import"}, importOnly.calls)

	generateOnly := newSpyBackendEngine()
	generateOnly.ops = []kmip.Operation{kmip.OpCreateKeyPair, kmip.OpSign}
	svc, _ = newTestKMS(t, "spy-1", generateOnly)
	_, err = svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: priv, Name: "k"})
	assert.EqualError(t, err, "key type ECDSA is not supported in engine spy")
	assert.Empty(t, generateOnly.calls)
}

func TestDeleteKeyGoesThroughBackend(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, rows := newTestKMS(t, "spy-1", engine)
	key, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	require.NoError(t, err)
	engine.calls = nil

	require.NoError(t, svc.DeleteKeyByID(context.Background(), services.GetKeyInput{Identifier: key.ID}))

	assert.Equal(t, []string{"Load", "Destroy"}, engine.calls)
	assert.NotContains(t, engine.keys, key.EngineKeyID)
	assert.Empty(t, rows.rows)
}

func TestSignMessageGoesThroughBackend(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "spy-1", engine)
	key, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	require.NoError(t, err)

	sig, err := svc.SignMessage(context.Background(), services.SignMessageInput{Identifier: key.ID, Algorithm: "ECDSA_SHA_256", Message: []byte("lamassu"), MessageType: models.Raw})
	require.NoError(t, err)

	require.Len(t, engine.loads, 1)
	assert.Equal(t, cryptoengines.KeyRef{ID: key.ID, EngineKeyID: key.EngineKeyID, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}, engine.loads[0])
	digest := sha256.Sum256([]byte("lamassu"))
	assert.True(t, ecdsa.VerifyASN1(parsePublicKeyForTest(t, key.PublicKey).(*ecdsa.PublicKey), digest[:], sig.Signature))
}

// A CryptoEngine without a native Backend is wrapped by the legacy adapter: signing reaches GetPrivateKeyByID.
func TestSignMessageThroughWrappedCryptoEngine(t *testing.T) {
	signer, publicKey, keyID := newNamedKey(t)
	engine := &namedKeysEngine{keys: map[string]crypto.Signer{keyID: signer}}
	svc, rows := newTestKMS(t, "named-1", engine)
	rows.add(&models.Key{ID: seededID, EngineKeyID: keyID, Digest: keyID, EngineID: "named-1", Algorithm: "ECDSA", Size: 256, PublicKey: publicKey, HasPrivateKey: true})

	sig, err := svc.SignMessage(context.Background(), services.SignMessageInput{Identifier: seededID, Algorithm: "ECDSA_SHA_256", Message: []byte("lamassu"), MessageType: models.Raw})
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("lamassu"))
	assert.True(t, ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), digest[:], sig.Signature))
}

func TestSignMessageKeyNotInEngine(t *testing.T) {
	_, publicKey, keyID := newNamedKey(t)
	engine := &namedKeysEngine{keys: map[string]crypto.Signer{}}
	svc, rows := newTestKMS(t, "named-1", engine)
	rows.add(&models.Key{ID: seededID, EngineKeyID: keyID, Digest: keyID, EngineID: "named-1", Algorithm: "ECDSA", Size: 256, PublicKey: publicKey, HasPrivateKey: true})

	_, err := svc.SignMessage(context.Background(), services.SignMessageInput{Identifier: seededID, Algorithm: "ECDSA_SHA_256", Message: []byte("lamassu"), MessageType: models.Raw})
	assert.EqualError(t, err, "could not get signing key")
}

// D1: verification uses the stored public key, so a public-only key, which no engine holds, verifies.
func TestVerifySignaturePublicOnlyKey(t *testing.T) {
	signer, publicKey, keyID := newNamedKey(t)
	engine := newSpyBackendEngine()
	svc, rows := newTestKMS(t, "spy-1", engine)
	rows.add(&models.Key{ID: seededID, EngineKeyID: keyID, Digest: keyID, EngineID: "spy-1", Algorithm: "ECDSA", Size: 256, PublicKey: publicKey, HasPrivateKey: false})

	digest := sha256.Sum256([]byte("lamassu"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	res, err := svc.VerifySignature(context.Background(), services.VerifySignInput{Identifier: seededID, Algorithm: "ECDSA_SHA_256", Signature: sig, Message: []byte("lamassu"), MessageType: models.Raw})
	require.NoError(t, err)
	assert.True(t, res.Valid)

	res, err = svc.VerifySignature(context.Background(), services.VerifySignInput{Identifier: seededID, Algorithm: "ECDSA_SHA_256", Signature: sig, Message: []byte("tampered"), MessageType: models.Raw})
	require.NoError(t, err)
	assert.False(t, res.Valid)
	assert.Empty(t, engine.calls, "verification does not reach the engine")
}

func TestVerifySignatureBadStoredPublicKey(t *testing.T) {
	svc, rows := newTestKMS(t, "spy-1", newSpyBackendEngine())
	rows.add(&models.Key{ID: seededID, EngineKeyID: "bad", EngineID: "spy-1", Algorithm: "ECDSA", Size: 256, PublicKey: "!!", HasPrivateKey: true})

	_, err := svc.VerifySignature(context.Background(), services.VerifySignInput{Identifier: seededID, Algorithm: "ECDSA_SHA_256", Signature: []byte{1}, Message: []byte("m"), MessageType: models.Raw})
	assert.Error(t, err)
}

func TestVerifySignatureAlgorithmMismatch(t *testing.T) {
	_, publicKey, keyID := newNamedKey(t)
	svc, rows := newTestKMS(t, "spy-1", newSpyBackendEngine())
	rows.add(&models.Key{ID: seededID, EngineKeyID: keyID, Digest: keyID, EngineID: "spy-1", Algorithm: "ECDSA", Size: 256, PublicKey: publicKey, HasPrivateKey: true})

	_, err := svc.VerifySignature(context.Background(), services.VerifySignInput{Identifier: seededID, Algorithm: "RSASSA_PSS_SHA_256", Signature: []byte{1}, Message: []byte("m"), MessageType: models.Raw})
	assert.EqualError(t, err, "key is not RSA key")
}

func parsePublicKeyForTest(t *testing.T, stored string) crypto.PublicKey {
	t.Helper()
	pub, err := parseStoredPublicKey(stored)
	require.NoError(t, err)
	return pub
}

// The KMS assigns the object id before calling the backend, and the stored key carries it (C2).
func TestCreateKeyAssignsUUIDBeforeGenerate(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "spy-1", engine)
	key, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	require.NoError(t, err)

	require.Len(t, engine.specIDs, 1)
	assert.Equal(t, key.ID, engine.specIDs[0])
	assert.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, key.ID)
}

// seededID is the id of a key a test stores directly in the repository.
const seededID = "7a6b5c4d-3e2f-4a1b-8c9d-0e1f2a3b4c5d"
