//go:build !windows

package pkcs11

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/miekg/pkcs11"
)

// AES keys live in the token (C4 D6): generated with CKM_AES_KEY_GEN, sensitive and non-extractable, used with
// CKM_AES_GCM only. The IV is drawn by the KMS, so a token without a usable RNG still works.

const (
	gcmIVBytes  = 12
	gcmTagBits  = 128
	gcmTagBytes = gcmTagBits / 8
)

// aesLengthsFrom returns the AES lengths a token can generate and use with GCM, given the CKM_AES_KEY_GEN mechanism info.
// PKCS#11 gives AES key sizes in bytes; some tokens report bits, which a maximum of 128 or more gives away.
func aesLengthsFrom(gen pkcs11.MechanismInfo, hasGen, hasGCM bool) []int {
	if !hasGen || !hasGCM {
		return nil
	}
	unit := uint(8)
	if gen.MaxKeySize >= 128 {
		unit = 1
	}
	var out []int
	for _, bits := range []int{128, 192, 256} {
		size := uint(bits) / unit
		if size >= gen.MinKeySize && size <= gen.MaxKeySize {
			out = append(out, bits)
		}
	}
	return out
}

// probeAESLengths asks the token once, at startup, for the mechanisms AES needs.
func probeAESLengths(ctx *pkcs11.Ctx, slotID uint) []int {
	gen, genErr := ctx.GetMechanismInfo(slotID, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_GEN, nil)})
	_, gcmErr := ctx.GetMechanismInfo(slotID, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, nil)})
	return aesLengthsFrom(gen, genErr == nil, gcmErr == nil)
}

func (hsmContext *pkcs11EngineContext) generateAES(ctx context.Context, spec cryptoengines.GenerateSpec) (cryptoengines.KeyHandle, error) {
	if spec.Algorithm != kmip.AES || !hsmContext.Capabilities().Supports(kmip.OpCreate, kmip.AES, spec.Length) {
		return nil, ErrUnsupported
	}
	if err := hsmContext.refuseTakenID(ctx, spec.ID); err != nil {
		return nil, err
	}
	session, err := hsmContext.openLoggedInSession()
	if err != nil {
		return nil, err
	}
	defer hsmContext.lowApi.CloseSession(session)

	id := []byte(spec.ID)
	object, err := hsmContext.lowApi.GenerateKey(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_KEY_GEN, nil)},
		[]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
			pkcs11.NewAttribute(pkcs11.CKA_VALUE_LEN, spec.Length/8),
			pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
			pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
			pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
			pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
			pkcs11.NewAttribute(pkcs11.CKA_WRAP, false),
			pkcs11.NewAttribute(pkcs11.CKA_UNWRAP, false),
			pkcs11.NewAttribute(pkcs11.CKA_DERIVE, false),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, false),
			pkcs11.NewAttribute(pkcs11.CKA_VERIFY, false),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, id),
		})
	if err != nil {
		return nil, fmt.Errorf("could not generate key %s in the token: %w", spec.ID, err)
	}
	ref := cryptoengines.KeyRef{ID: spec.ID, EngineKeyID: spec.ID, ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: spec.Length}
	return &aesObjectHandle{ref: ref, object: object, engine: hsmContext}, nil
}

// findSecretObject finds the secret key object labelled ref, else the one whose CKA_ID is ref, as for private keys.
func (hsmContext *pkcs11EngineContext) findSecretObject(session pkcs11.SessionHandle, ref string) (pkcs11.ObjectHandle, bool, error) {
	for _, attr := range []uint{pkcs11.CKA_LABEL, pkcs11.CKA_ID} {
		handles, err := findAllObjects(*hsmContext.lowApi, session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
			pkcs11.NewAttribute(attr, []byte(ref)),
		})
		if err != nil {
			return 0, false, err
		}
		if len(handles) > 0 {
			return handles[0], true, nil
		}
	}
	return 0, false, nil
}

func (hsmContext *pkcs11EngineContext) loadAES(ref cryptoengines.KeyRef) (cryptoengines.KeyHandle, error) {
	session, err := hsmContext.openLoggedInSession()
	if err != nil {
		return nil, err
	}
	defer hsmContext.lowApi.CloseSession(session)
	object, found, err := hsmContext.findSecretObject(session, ref.EngineKeyID)
	if err != nil {
		return nil, fmt.Errorf("could not look up key %s in the token: %w", ref.ID, err)
	}
	if !found {
		return nil, fmt.Errorf("key %s not found in the token", ref.ID)
	}
	return &aesObjectHandle{ref: ref, object: object, engine: hsmContext}, nil
}

func (hsmContext *pkcs11EngineContext) destroyAES(ctx context.Context, ref cryptoengines.KeyRef) error {
	session, err := hsmContext.openLoggedInSession()
	if err != nil {
		return err
	}
	defer hsmContext.lowApi.CloseSession(session)
	object, found, err := hsmContext.findSecretObject(session, ref.EngineKeyID)
	if err != nil {
		return fmt.Errorf("could not look up key %s in the token: %w", ref.ID, err)
	}
	lFunc := helpers.ConfigureLogger(ctx, hsmContext.logger)
	if !found {
		lFunc.Warnf("key %s: its material was already gone, Destroy completes", ref.ID)
		return nil
	}
	if err := hsmContext.lowApi.DestroyObject(session, object); err != nil {
		return fmt.Errorf("could not destroy key %s: %w", ref.ID, err)
	}
	lFunc.Infof("key %s: destroyed its secret key object", ref.ID)
	return nil
}

// aesObjectHandle is a secret key object of the token. It holds no key bytes, so it has nothing to zero.
type aesObjectHandle struct {
	ref    cryptoengines.KeyRef
	object pkcs11.ObjectHandle
	engine *pkcs11EngineContext
}

var _ cryptoengines.SymmetricCipher = (*aesObjectHandle)(nil)

func (h *aesObjectHandle) Ref() cryptoengines.KeyRef { return h.ref }

func (h *aesObjectHandle) Encrypt(_ context.Context, p cryptopolicy.Params, plaintext, aad []byte) (cryptoengines.CipherOut, error) {
	if p.Mode != kmip.ModeGCM {
		return cryptoengines.CipherOut{}, cryptoengines.ErrModeNotSupported
	}
	iv := make([]byte, gcmIVBytes)
	if _, err := rand.Read(iv); err != nil {
		return cryptoengines.CipherOut{}, err
	}
	sealed, err := h.run(iv, aad, func(api *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism) ([]byte, error) {
		if err := api.EncryptInit(session, mech, h.object); err != nil {
			return nil, err
		}
		return api.Encrypt(session, plaintext)
	})
	if err != nil {
		return cryptoengines.CipherOut{}, fmt.Errorf("could not encrypt with key %s: %w", h.ref.ID, err)
	}
	if len(sealed) < gcmTagBytes {
		return cryptoengines.CipherOut{}, errors.New("the token returned a GCM output without tag")
	}
	cut := len(sealed) - gcmTagBytes
	return cryptoengines.CipherOut{Ciphertext: sealed[:cut], IV: iv, Tag: sealed[cut:]}, nil
}

func (h *aesObjectHandle) Decrypt(_ context.Context, p cryptopolicy.Params, in cryptoengines.CipherOut, aad []byte) ([]byte, error) {
	if p.Mode != kmip.ModeGCM {
		return nil, cryptoengines.ErrModeNotSupported
	}
	if len(in.IV) != gcmIVBytes || len(in.Tag) != gcmTagBytes {
		return nil, cryptoengines.ErrAuthentication
	}
	sealed := append(append(make([]byte, 0, len(in.Ciphertext)+gcmTagBytes), in.Ciphertext...), in.Tag...)
	var decryptErr error
	plain, err := h.run(in.IV, aad, func(api *pkcs11.Ctx, session pkcs11.SessionHandle, mech []*pkcs11.Mechanism) ([]byte, error) {
		if err := api.DecryptInit(session, mech, h.object); err != nil {
			return nil, err
		}
		out, err := api.Decrypt(session, sealed)
		decryptErr = err
		return out, err
	})
	if decryptErr != nil {
		// Tokens report a GCM tag that does not verify with different codes (CKR_ENCRYPTED_DATA_INVALID,
		// CKR_ENCRYPTED_DATA_LEN_RANGE, CKR_GENERAL_ERROR on SoftHSM): once the operation started, a failure is an
		// authentication failure. The code is logged for diagnosis, never returned.
		h.engine.logger.Debugf("key %s: the token refused the decryption: %s", h.ref.ID, decryptErr)
		return nil, cryptoengines.ErrAuthentication
	}
	if err != nil {
		return nil, fmt.Errorf("could not decrypt with key %s: %w", h.ref.ID, err)
	}
	return plain, nil
}

// run opens a session and runs op with the CKM_AES_GCM mechanism for iv and aad.
func (h *aesObjectHandle) run(iv, aad []byte, op func(*pkcs11.Ctx, pkcs11.SessionHandle, []*pkcs11.Mechanism) ([]byte, error)) ([]byte, error) {
	session, err := h.engine.openLoggedInSession()
	if err != nil {
		return nil, err
	}
	defer h.engine.lowApi.CloseSession(session)
	params := pkcs11.NewGCMParams(iv, aad, gcmTagBits)
	defer params.Free()
	return op(h.engine.lowApi, session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_GCM, params)})
}
