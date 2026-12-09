package services

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func aesKey(t *testing.T, svc services.KMSService, in services.CreateKeyInput) *models.Key {
	t.Helper()
	if in.Algorithm == "" {
		in.Algorithm, in.Size = "AES", 256
	}
	if in.Name == "" {
		in.Name = "aes"
	}
	key, err := svc.CreateKey(ctx, in)
	require.NoError(t, err)
	return key
}

func encrypt(svc services.KMSService, id string, plaintext, aad []byte) (*models.EncryptOutput, error) {
	return svc.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: byKey(id), Plaintext: plaintext, AAD: aad})
}

func TestEncryptDecryptGCM(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{})
	key := aesKey(t, svc, services.CreateKeyInput{})
	out, err := encrypt(svc, key.ID, []byte("telemetry"), []byte("device-1"))
	require.NoError(t, err)
	assert.Equal(t, kmip.ModeGCM, out.Mode)
	assert.Len(t, out.IV, 12)
	assert.Len(t, out.Tag, 16)

	plain, err := svc.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: byKey(key.ID), Ciphertext: out.Ciphertext,
		IV: out.IV, Tag: out.Tag, AAD: []byte("device-1")})
	require.NoError(t, err)
	assert.Equal(t, []byte("telemetry"), plain.Plaintext)

	byObject, err := svc.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: services.KeyActionInput{ObjectID: key.ID}, Plaintext: []byte("x")})
	require.NoError(t, err, "KMIP addresses the object by its Unique Identifier")
	assert.NotEmpty(t, byObject.Ciphertext)
}

// Review Focus 1: whatever was tampered with, the answer is the same fixed Cryptographic Failure.
func TestDecryptTampered(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{})
	key := aesKey(t, svc, services.CreateKeyInput{})
	for name, tamper := range map[string]func(in *services.DecryptInput){
		"ciphertext": func(in *services.DecryptInput) { in.Ciphertext[0] ^= 1 },
		"iv":         func(in *services.DecryptInput) { in.IV[0] ^= 1 },
		"tag":        func(in *services.DecryptInput) { in.Tag[0] ^= 1 },
		"aad":        func(in *services.DecryptInput) { in.AAD = []byte("other") },
	} {
		t.Run(name, func(t *testing.T) {
			out, err := encrypt(svc, key.ID, []byte("telemetry"), []byte("device-1"))
			require.NoError(t, err)
			in := services.DecryptInput{KeyActionInput: byKey(key.ID), Ciphertext: out.Ciphertext, IV: out.IV, Tag: out.Tag, AAD: []byte("device-1")}
			tamper(&in)
			_, err = svc.DecryptMessage(ctx, in)
			assert.ErrorIs(t, err, errs.ErrCryptographicFailure)
			assert.Equal(t, errs.ErrCryptographicFailure.Error(), err.Error())
		})
	}
}

// Review Focus 2: a key of the wrong kind is refused before the engine is asked.
func TestWrongKeyKind(t *testing.T) {
	svc, _, engine, ecKey := lifecycleKMS(t)
	_, err := encrypt(svc, ecKey.ID, []byte("x"), nil)
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed)
	_, err = svc.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: byKey(ecKey.ID), Ciphertext: []byte("x"), IV: make([]byte, 12), Tag: make([]byte, 16)})
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed)
	assert.Empty(t, engine.loads)

	aesSvc, _ := newAESKMS(t, cryptopolicy.Policy{})
	key := aesKey(t, aesSvc, services.CreateKeyInput{})
	_, err = aesSvc.SignMessage(ctx, services.SignMessageInput{Identifier: key.ID, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), MessageType: models.Raw})
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed)
	_, err = aesSvc.VerifySignature(ctx, services.VerifySignInput{Identifier: key.ID, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), Signature: []byte("s"), MessageType: models.Raw})
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed)
}

// gcmOnlyEngine is an engine whose handles only do GCM, as PKCS#11.
type gcmOnlyEngine struct{ *softEngine }

type gcmOnlyHandle struct{ cryptoengines.SymmetricCipher }

func (h gcmOnlyHandle) Encrypt(ctx context.Context, p cryptopolicy.Params, pt, aad []byte) (cryptoengines.CipherOut, error) {
	if p.Mode != kmip.ModeGCM {
		return cryptoengines.CipherOut{}, cryptoengines.ErrModeNotSupported
	}
	return h.SymmetricCipher.Encrypt(ctx, p, pt, aad)
}

func (e gcmOnlyEngine) Load(ctx context.Context, ref cryptoengines.KeyRef) (cryptoengines.KeyHandle, error) {
	h, err := e.softEngine.Load(ctx, ref)
	if err != nil {
		return nil, err
	}
	return gcmOnlyHandle{h.(cryptoengines.SymmetricCipher)}, nil
}

func TestECBOnAnEngineWithoutIt(t *testing.T) {
	repo := newMemKMSRepo()
	svc := newTestKMSWithPolicy(t, repo, cryptopolicy.Policy{AllowECB: true}, namedEngine{"hsm-1", gcmOnlyEngine{newSoftEngine()}})
	ecb := kmip.ModeECB
	key := aesKey(t, svc, services.CreateKeyInput{Parameters: &kmip.CryptographicParameters{BlockCipherMode: &ecb}})
	_, err := encrypt(svc, key.ID, make([]byte, 16), nil)
	assert.ErrorIs(t, err, errs.ErrFeatureNotSupported)
}

// Review Focus 3, revised by the security review (C4 D23): the policy runs on every use, so a key with ECB as default
// stops encrypting with ECB once the switch is off; and an ECB key never does GCM, even when asked.
func TestECBDefaultAfterSwitchOff(t *testing.T) {
	repo := newMemKMSRepo()
	engine := newSoftEngine()
	ecb, gcm := kmip.ModeECB, kmip.ModeGCM
	on := newTestKMSWithPolicy(t, repo, cryptopolicy.Policy{AllowECB: true}, namedEngine{"soft-1", engine})
	key := aesKey(t, on, services.CreateKeyInput{Parameters: &kmip.CryptographicParameters{BlockCipherMode: &ecb}})
	out, err := encrypt(on, key.ID, make([]byte, 16), nil)
	require.NoError(t, err)
	assert.Equal(t, kmip.ModeECB, out.Mode)
	assert.Empty(t, out.IV)

	off := newTestKMSWithPolicy(t, repo, cryptopolicy.Policy{}, namedEngine{"soft-1", engine})
	_, err = encrypt(off, key.ID, make([]byte, 16), nil)
	assert.ErrorIs(t, err, errs.ErrFeatureNotSupported)
	_, err = off.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: byKey(key.ID), Plaintext: []byte("x"),
		Parameters: &kmip.CryptographicParameters{BlockCipherMode: &gcm}})
	assert.ErrorIs(t, err, errs.ErrBadCryptographicParameters, "an ECB key is bound to ECB and CBC")
}

func TestAADNeedsGCM(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{AllowCBC: true})
	cbc := kmip.ModeCBC
	key := aesKey(t, svc, services.CreateKeyInput{Parameters: &kmip.CryptographicParameters{BlockCipherMode: &cbc}})
	_, err := svc.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: byKey(key.ID), Plaintext: make([]byte, 16),
		AAD: []byte("ctx"), Parameters: &kmip.CryptographicParameters{BlockCipherMode: &cbc}})
	assert.ErrorIs(t, err, errs.ErrBadCryptographicParameters)
}

func TestDecryptDeactivatedAllowedCompromisedRefused(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{})
	key := aesKey(t, svc, services.CreateKeyInput{})
	out, err := encrypt(svc, key.ID, []byte("x"), nil)
	require.NoError(t, err)
	decrypt := func() error {
		_, err := svc.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: byKey(key.ID), Ciphertext: out.Ciphertext, IV: out.IV, Tag: out.Tag})
		return err
	}
	_, err = svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	assert.NoError(t, decrypt(), "Deactivated keeps Decrypt")
	_, err = encrypt(svc, key.ID, []byte("x"), nil)
	assert.ErrorIs(t, err, errs.ErrKeyWrongState, "Deactivated loses Encrypt")

	_, err = svc.RevokeKey(ctx, compromised(byKey(key.ID)))
	require.NoError(t, err)
	assert.ErrorIs(t, decrypt(), errs.ErrKeyWrongState, "Compromised loses Decrypt")
}

func TestEncryptConsumesByteLimit(t *testing.T) {
	svc, repo := newAESKMS(t, cryptopolicy.Policy{})
	key := aesKey(t, svc, services.CreateKeyInput{})
	repo.object(key.ID).UsageLimits = &kmip.UsageLimits{Total: 10, Count: 10, Unit: kmip.UnitByte}
	_, err := encrypt(svc, key.ID, []byte("123456"), nil)
	require.NoError(t, err)
	_, err = encrypt(svc, key.ID, []byte("123456"), nil)
	assert.ErrorIs(t, err, errs.ErrKeyUsageLimitExceeded)
}

func TestEncryptRefusesEmptyPlaintext(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{})
	key := aesKey(t, svc, services.CreateKeyInput{})
	_, err := encrypt(svc, key.ID, nil, nil)
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	_, err = svc.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: byKey(key.ID)})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
}

// closingEngine records whether the handles it loads are closed.
type closingEngine struct {
	*softEngine
	closed *int
}

type closingHandle struct {
	cryptoengines.SymmetricCipher
	closed *int
}

func (h closingHandle) Close() error { *h.closed++; return nil }

func (e closingEngine) Load(ctx context.Context, ref cryptoengines.KeyRef) (cryptoengines.KeyHandle, error) {
	h, err := e.softEngine.Load(ctx, ref)
	if err != nil {
		return nil, err
	}
	return closingHandle{h.(cryptoengines.SymmetricCipher), e.closed}, nil
}

func TestHandleClosed(t *testing.T) {
	closed := 0
	repo := newMemKMSRepo()
	svc := newTestKMSWithPolicy(t, repo, cryptopolicy.Policy{}, namedEngine{"soft-1", closingEngine{newSoftEngine(), &closed}})
	key := aesKey(t, svc, services.CreateKeyInput{})
	out, err := encrypt(svc, key.ID, []byte("x"), nil)
	require.NoError(t, err)
	assert.Equal(t, 1, closed)
	_, err = svc.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: byKey(key.ID), Ciphertext: out.Ciphertext, IV: out.IV, Tag: make([]byte, 16)})
	require.Error(t, err)
	assert.Equal(t, 2, closed, "closed on error too")
}

// Destroying an AES key destroys its material in the engine, as for a private key.
func TestDestroyAESKeyDestroysMaterial(t *testing.T) {
	engine := newSoftEngine()
	repo := newMemKMSRepo()
	svc := newTestKMSWithPolicy(t, repo, cryptopolicy.Policy{}, namedEngine{"soft-1", engine})
	key := aesKey(t, svc, services.CreateKeyInput{})
	_, err := svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	_, err = svc.DestroyKey(ctx, byKey(key.ID))
	require.NoError(t, err)
	_, err = engine.Load(ctx, cryptoengines.KeyRef{ID: key.ID, EngineKeyID: key.EngineKeyID, ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: 256})
	assert.Error(t, err, "the material is gone")
}

func TestSignAndVerifyByObjectID(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	sig, err := svc.SignMessage(ctx, services.SignMessageInput{ObjectID: key.ID, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), MessageType: models.Raw})
	require.NoError(t, err)
	valid, err := svc.VerifySignature(ctx, services.VerifySignInput{ObjectID: key.PublicKeyID, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), Signature: sig.Signature, MessageType: models.Raw})
	require.NoError(t, err)
	assert.True(t, valid.Valid)

	_, err = svc.VerifySignature(ctx, services.VerifySignInput{ObjectID: key.ID, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), Signature: sig.Signature, MessageType: models.Raw})
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed, "KMIP verifies with the public object")
	_, err = svc.SignMessage(ctx, services.SignMessageInput{ObjectID: key.PublicKeyID, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), MessageType: models.Raw})
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed, "a public object does not sign")
	_, err = svc.SignMessage(ctx, services.SignMessageInput{Identifier: key.ID, ObjectID: key.ID, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), MessageType: models.Raw})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest, "one addressing at a time")
}

func TestGetKeyAttributesReturnsCryptographicParameters(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{AllowECB: true})
	ecb := kmip.ModeECB
	key := aesKey(t, svc, services.CreateKeyInput{Parameters: &kmip.CryptographicParameters{BlockCipherMode: &ecb}})
	attrs, err := svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: byKey(key.ID), Names: []string{"CryptographicParameters"}})
	require.NoError(t, err)
	require.Len(t, attrs.Attributes, 1)
	assert.Equal(t, kmip.CryptographicParameters{BlockCipherMode: &ecb}, attrs.Attributes[0].Value)
}

// Security review (C4 D23): with ECB and CBC turned on, a GCM key still refuses them per request. Otherwise a principal
// allowed only to encrypt could ask for E_K(IV||counter) in ECB (or CBC with a chosen IV) and decrypt any GCM ciphertext
// of the key without the decrypt permission.
func TestGCMKeyCannotBeDrivenInECBOrCBC(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{AllowECB: true, AllowCBC: true})
	key := aesKey(t, svc, services.CreateKeyInput{})
	out, err := encrypt(svc, key.ID, []byte("telemetry"), nil)
	require.NoError(t, err)
	counterBlock := append(append([]byte{}, out.IV...), 0, 0, 0, 2)
	for _, m := range []kmip.BlockCipherMode{kmip.ModeECB, kmip.ModeCBC} {
		_, err := svc.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: byKey(key.ID), Plaintext: counterBlock,
			Parameters: &kmip.CryptographicParameters{BlockCipherMode: &m, PaddingMethod: ptr(kmip.PaddingNone)}})
		assert.ErrorIs(t, err, errs.ErrBadCryptographicParameters, m.String())
	}
}
