//go:build !windows

package pkcs11

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/miekg/pkcs11"
)

// The engine implements cryptoengines.Backend natively (N2): Generate and Import name the private and public objects
// after the object id at creation time (CKA_ID = CKA_LABEL = id), with no rename; the reference is the id. Keys created
// before N2 keep their reference (the digest label, or the CKA_ID). The CryptoEngine methods stay for the upgrade tool
// and the upgrade check.

// ErrUnsupported is returned for what the engine cannot do: objects other than private and secret keys, algorithms or
// lengths the token does not declare.
var ErrUnsupported = errors.New("unsupported by the PKCS#11 engine")

var _ cryptoengines.Backend = (*pkcs11EngineContext)(nil)

var curvesByLength = map[int]elliptic.Curve{
	224: elliptic.P224(),
	256: elliptic.P256(),
	384: elliptic.P384(),
	521: elliptic.P521(),
}

// Capabilities lists the signing keys the token declares and, when it has CKM_AES_KEY_GEN and CKM_AES_GCM, AES (C4).
func (hsmContext *pkcs11EngineContext) Capabilities() cryptoengines.Capabilities {
	caps := cryptoengines.SigningCapabilities(hsmContext.engineInfo)
	caps.Items = append(caps.Items, cryptoengines.SymmetricCapabilities(hsmContext.aesLengths).Items...)
	return caps
}

// Generate creates the key pair in the token, with CKA_ID and CKA_LABEL set to spec.ID on both objects.
func (hsmContext *pkcs11EngineContext) Generate(ctx context.Context, spec cryptoengines.GenerateSpec) (cryptoengines.KeyHandle, error) {
	if spec.ID == "" {
		return nil, cryptoengines.ErrIDRequired
	}
	if spec.ObjectType == kmip.SymmetricKey {
		return hsmContext.generateAES(ctx, spec)
	}
	if spec.ObjectType != kmip.PrivateKey || !hsmContext.Capabilities().Supports(kmip.OpCreateKeyPair, spec.Algorithm, spec.Length) {
		return nil, ErrUnsupported
	}
	if err := hsmContext.refuseTakenID(ctx, spec.ID); err != nil {
		return nil, err
	}

	id := []byte(spec.ID)
	var (
		signer crypto.Signer
		err    error
	)
	switch spec.Algorithm {
	case kmip.RSA:
		signer, err = hsmContext.api.GenerateRSAKeyPairWithLabel(id, id, spec.Length)
	case kmip.ECDSA:
		curve, ok := curvesByLength[spec.Length]
		if !ok {
			return nil, ErrUnsupported
		}
		signer, err = hsmContext.api.GenerateECDSAKeyPairWithLabel(id, id, curve)
	default:
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, fmt.Errorf("could not generate key %s in the token: %w", spec.ID, err)
	}
	return &signerHandle{ref: cryptoengines.KeyRef{ID: spec.ID, EngineKeyID: spec.ID, ObjectType: kmip.PrivateKey, Algorithm: spec.Algorithm, Length: spec.Length}, Signer: signer}, nil
}

// Import creates the private and public objects of spec.Private, with CKA_ID and CKA_LABEL set to spec.ID. Some tokens
// refuse public key objects and derive them from the private one (NetHSM), so a refused public object is only logged;
// what matters is that the key then loads. If it does not, the private object is destroyed and Import fails.
func (hsmContext *pkcs11EngineContext) Import(ctx context.Context, spec cryptoengines.ImportSpec) (cryptoengines.KeyHandle, error) {
	if spec.ID == "" {
		return nil, cryptoengines.ErrIDRequired
	}
	if spec.ObjectType != kmip.PrivateKey {
		return nil, ErrUnsupported
	}
	var (
		alg    kmip.CryptographicAlgorithm
		length int
	)
	switch k := spec.Private.(type) {
	case *rsa.PrivateKey:
		alg, length = kmip.RSA, k.N.BitLen()
	case *ecdsa.PrivateKey:
		alg, length = kmip.ECDSA, k.Params().BitSize
	default:
		return nil, ErrUnsupported
	}
	if !hsmContext.Capabilities().Supports(kmip.OpRegister, alg, length) {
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
	var (
		private pkcs11.ObjectHandle
		pubErr  error
	)
	switch k := spec.Private.(type) {
	case *rsa.PrivateKey:
		private, pubErr, err = hsmContext.createRSAObjects(session, k, id, id)
	case *ecdsa.PrivateKey:
		private, pubErr, err = hsmContext.createECDSAObjects(session, k, id, id)
	}
	if err != nil {
		return nil, fmt.Errorf("could not import key %s into the token: %w", spec.ID, err)
	}
	lFunc := helpers.ConfigureLogger(ctx, hsmContext.logger)
	if pubErr != nil {
		lFunc.Warnf("key %s: the token refused its public key object, relying on the one it derives: %s", spec.ID, pubErr)
	}

	h, err := hsmContext.Load(ctx, cryptoengines.KeyRef{ID: spec.ID, EngineKeyID: spec.ID, ObjectType: kmip.PrivateKey, Algorithm: alg, Length: length})
	if err != nil {
		if destroyErr := hsmContext.lowApi.DestroyObject(session, private); destroyErr != nil {
			lFunc.Errorf("key %s: could not destroy its private object after it failed to load, it may be an orphan: %s", spec.ID, destroyErr)
		}
		return nil, fmt.Errorf("key %s does not load after its import: %w", spec.ID, err)
	}
	return h, nil
}

// Load finds the key pair by CKA_LABEL, then by CKA_ID: native keys and digest-labelled keys by label, keys whose
// label could not be set by their CKA_ID.
func (hsmContext *pkcs11EngineContext) Load(ctx context.Context, ref cryptoengines.KeyRef) (cryptoengines.KeyHandle, error) {
	if ref.ObjectType != kmip.PrivateKey && ref.ObjectType != kmip.SymmetricKey {
		return nil, ErrUnsupported
	}
	if ref.EngineKeyID == "" {
		return nil, fmt.Errorf("key %s has no engine reference", ref.ID)
	}
	if ref.ObjectType == kmip.SymmetricKey {
		return hsmContext.loadAES(ref)
	}
	keys, err := hsmContext.api.FindKeyPairs(nil, []byte(ref.EngineKeyID))
	if err == nil && len(keys) == 0 {
		keys, err = hsmContext.api.FindKeyPairs([]byte(ref.EngineKeyID), nil)
	}
	if err != nil {
		return nil, fmt.Errorf("could not look up key %s in the token: %w", ref.ID, err)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("key %s not found in the token", ref.ID)
	}
	return &signerHandle{ref: ref, Signer: keys[0]}, nil
}

// Destroy destroys the public objects of the key, then its private object. It finds the private object as Load does
// (CKA_LABEL, then CKA_ID); when there is none, the key cannot be loaded either, and Destroy succeeds with a warning
// (N1 D13). The public objects go first: if the private one then fails, a retry still finds and destroys it.
func (hsmContext *pkcs11EngineContext) Destroy(ctx context.Context, ref cryptoengines.KeyRef) error {
	if ref.ObjectType != kmip.PrivateKey && ref.ObjectType != kmip.SymmetricKey {
		return ErrUnsupported
	}
	if ref.EngineKeyID == "" {
		return fmt.Errorf("key %s has no engine reference", ref.ID)
	}
	if ref.ObjectType == kmip.SymmetricKey {
		return hsmContext.destroyAES(ctx, ref)
	}
	lFunc := helpers.ConfigureLogger(ctx, hsmContext.logger)

	session, err := hsmContext.openLoggedInSession()
	if err != nil {
		return err
	}
	defer hsmContext.lowApi.CloseSession(session)

	private, found, err := hsmContext.findPrivateObject(session, ref.EngineKeyID)
	if err != nil {
		return fmt.Errorf("could not look up key %s in the token: %w", ref.ID, err)
	}
	if !found {
		lFunc.Warnf("key %s: its material was already gone, Destroy completes", ref.ID)
		return nil
	}

	attrs, err := hsmContext.lowApi.GetAttributeValue(session, private, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_ID, nil)})
	if err != nil {
		return fmt.Errorf("could not read the CKA_ID of key %s: %w", ref.ID, err)
	}
	// The public objects of a key are those sharing its CKA_ID, and those labelled with its reference: the legacy rename
	// sets CKA_LABEL before CKA_ID and goes on when the token refuses the CKA_ID of the public half. An empty CKA_ID
	// pairs with nothing (crypto11 cannot load such a key either), and searching for it would match the public objects
	// of other keys.
	searches := [][]*pkcs11.Attribute{{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, []byte(ref.EngineKeyID)),
	}}
	if len(attrs[0].Value) > 0 {
		searches = append(searches, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
			pkcs11.NewAttribute(pkcs11.CKA_ID, attrs[0].Value),
		})
	}
	var publics []pkcs11.ObjectHandle
	for _, template := range searches {
		found, err := findAllObjects(*hsmContext.lowApi, session, template)
		if err != nil {
			return fmt.Errorf("could not look up the public objects of key %s: %w", ref.ID, err)
		}
		for _, h := range found {
			if !slices.Contains(publics, h) {
				publics = append(publics, h)
			}
		}
	}
	for _, public := range publics {
		if err := hsmContext.lowApi.DestroyObject(session, public); err != nil {
			return fmt.Errorf("could not destroy a public object of key %s: %w", ref.ID, err)
		}
	}
	if err := hsmContext.lowApi.DestroyObject(session, private); err != nil {
		return fmt.Errorf("could not destroy the private object of key %s: %w", ref.ID, err)
	}
	lFunc.Infof("key %s: destroyed its private object and %d public objects", ref.ID, len(publics))
	return nil
}

// refuseTakenID fails when a private, public or secret key object already has id as CKA_ID or CKA_LABEL: two objects
// with one id would make the lookup ambiguous.
func (hsmContext *pkcs11EngineContext) refuseTakenID(ctx context.Context, id string) error {
	session, err := hsmContext.openLoggedInSession()
	if err != nil {
		return err
	}
	defer hsmContext.lowApi.CloseSession(session)

	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY, pkcs11.CKO_SECRET_KEY} {
		for _, attr := range []uint{pkcs11.CKA_ID, pkcs11.CKA_LABEL} {
			handles, err := findAllObjects(*hsmContext.lowApi, session, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
				pkcs11.NewAttribute(attr, []byte(id)),
			})
			if err != nil {
				return fmt.Errorf("could not check that id %s is free in the token: %w", id, err)
			}
			if len(handles) > 0 {
				return fmt.Errorf("the token already has a %s object with %s %s: an existing key is never reused", pkcs11ClassName(class), pkcs11AttributeName(attr), id)
			}
		}
	}
	return nil
}

// findPrivateObject finds the private object labelled ref, else the one whose CKA_ID is ref.
func (hsmContext *pkcs11EngineContext) findPrivateObject(session pkcs11.SessionHandle, ref string) (pkcs11.ObjectHandle, bool, error) {
	for _, attr := range []uint{pkcs11.CKA_LABEL, pkcs11.CKA_ID} {
		handles, err := findAllObjects(*hsmContext.lowApi, session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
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

// openLoggedInSession opens a read-write session on the engine's slot and logs the user in. lowApi is a context of its
// own, separate from crypto11's; CKR_USER_ALREADY_LOGGED_IN means the token is already authenticated.
func (hsmContext *pkcs11EngineContext) openLoggedInSession() (pkcs11.SessionHandle, error) {
	session, err := hsmContext.lowApi.OpenSession(hsmContext.slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return 0, fmt.Errorf("could not open a session: %w", err)
	}
	if err := hsmContext.lowApi.Login(session, pkcs11.CKU_USER, hsmContext.config.Pin); err != nil && err != pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
		_ = hsmContext.lowApi.CloseSession(session)
		return 0, fmt.Errorf("could not log in to the token: %w", err)
	}
	return session, nil
}

// findAllObjects returns every object matching template.
func findAllObjects(ctx pkcs11.Ctx, sh pkcs11.SessionHandle, template []*pkcs11.Attribute) (handles []pkcs11.ObjectHandle, err error) {
	if err = ctx.FindObjectsInit(sh, template); err != nil {
		return nil, err
	}
	defer func() {
		if finalErr := ctx.FindObjectsFinal(sh); err == nil {
			err = finalErr
		}
	}()
	for {
		batch, _, err := ctx.FindObjects(sh, 64)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			return handles, nil
		}
		handles = append(handles, batch...)
	}
}

// signerHandle is a key pair of the token and the reference it was loaded with.
type signerHandle struct {
	ref cryptoengines.KeyRef
	crypto.Signer
}

var _ cryptoengines.Signer = (*signerHandle)(nil)

func (h *signerHandle) Ref() cryptoengines.KeyRef { return h.ref }
