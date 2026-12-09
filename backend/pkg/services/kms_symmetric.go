package services

import (
	"context"
	"errors"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// symmetricObject is the AES key a request names: the key's only object (Identifier) or ObjectID. Any other kind of
// key is refused before its engine is asked.
func (svc *KMSServiceBackend) symmetricObject(ctx context.Context, in services.KeyActionInput) (*models.ManagedObject, error) {
	o, err := svc.attributeTarget(ctx, in)
	if err != nil {
		return nil, err
	}
	if o.ObjectType != kmip.SymmetricKey.String() {
		return nil, fmt.Errorf("%w: key %s is a %s, not a symmetric key", errs.ErrKeyUsageNotAllowed, o.ID, o.ObjectType)
	}
	return o, nil
}

// cipherFor runs the parts Encrypt and Decrypt share, in order: resolve the parameters (request over the key's stored
// ones, then the policy), run the guard and consume usage limits, load the key. The caller closes the handle.
func (svc *KMSServiceBackend) cipherFor(ctx context.Context, in services.KeyActionInput, req *kmip.CryptographicParameters,
	op kmip.Operation, iv, aad []byte, inputLen int) (cryptoengines.SymmetricCipher, cryptopolicy.Params, error) {
	o, err := svc.symmetricObject(ctx, in)
	if err != nil {
		return nil, cryptopolicy.Params{}, err
	}
	params, err := svc.policy.Resolve(req, o.CryptographicParameters, kmip.AES, op, iv)
	if err != nil {
		return nil, cryptopolicy.Params{}, policyError(err)
	}
	if params.Mode != kmip.ModeGCM && len(aad) > 0 {
		return nil, cryptopolicy.Params{}, fmt.Errorf("%w: additional authenticated data needs GCM", errs.ErrBadCryptographicParameters)
	}
	if _, err := svc.guardUse(ctx, o.ID, op, inputLen); err != nil {
		return nil, cryptopolicy.Params{}, err
	}
	backend, ok := svc.backends[o.EngineID]
	if !ok {
		return nil, cryptopolicy.Params{}, fmt.Errorf("engine with id %s not found", o.EngineID)
	}
	handle, err := backend.Load(ctx, cryptoengines.KeyRef{ID: o.ID, EngineKeyID: o.EngineKeyID, ObjectType: kmip.SymmetricKey,
		Algorithm: kmip.AES, Length: o.Length})
	if err != nil {
		return nil, cryptopolicy.Params{}, svc.internalError(ctx, err, "could not load key "+o.ID)
	}
	cipher, ok := handle.(cryptoengines.SymmetricCipher)
	if !ok {
		cryptoengines.Close(handle)
		return nil, cryptopolicy.Params{}, svc.internalError(ctx, errors.New("the engine returned a key that cannot encrypt"), "could not load key "+o.ID)
	}
	return cipher, params, nil
}

// cipherError maps a backend's cipher errors to the KMS errors. Any other error is hidden: its text may name the
// provider.
func (svc *KMSServiceBackend) cipherError(ctx context.Context, err error, id string) error {
	switch {
	case errors.Is(err, cryptoengines.ErrAuthentication):
		return errs.ErrCryptographicFailure
	case errors.Is(err, cryptoengines.ErrDataLength):
		return fmt.Errorf("%w: %w", errs.ErrBadCryptographicParameters, err)
	case errors.Is(err, cryptoengines.ErrModeNotSupported):
		return fmt.Errorf("%w: the engine of key %s does not offer this mode", errs.ErrFeatureNotSupported, id)
	}
	return svc.internalError(ctx, err, "could not use key "+id)
}

func (svc *KMSServiceBackend) EncryptMessage(ctx context.Context, input services.EncryptInput) (*models.EncryptOutput, error) {
	if len(input.Plaintext) == 0 {
		return nil, fmt.Errorf("%w: plaintext required", errs.ErrValidateBadRequest)
	}
	cipher, params, err := svc.cipherFor(ctx, input.KeyActionInput, input.Parameters, kmip.OpEncrypt, input.IV, input.AAD, len(input.Plaintext))
	if err != nil {
		return nil, err
	}
	defer cryptoengines.Close(cipher)
	out, err := cipher.Encrypt(ctx, params, input.Plaintext, input.AAD)
	if err != nil {
		return nil, svc.cipherError(ctx, err, cipher.Ref().ID)
	}
	chelpers.ConfigureLogger(ctx, svc.logger).Debugf("key %s encrypted %d bytes with %s", cipher.Ref().ID, len(input.Plaintext), params.Mode)
	return &models.EncryptOutput{Ciphertext: out.Ciphertext, IV: out.IV, Tag: out.Tag, Mode: params.Mode}, nil
}

func (svc *KMSServiceBackend) DecryptMessage(ctx context.Context, input services.DecryptInput) (*models.DecryptOutput, error) {
	if len(input.Ciphertext) == 0 {
		return nil, fmt.Errorf("%w: ciphertext required", errs.ErrValidateBadRequest)
	}
	cipher, params, err := svc.cipherFor(ctx, input.KeyActionInput, input.Parameters, kmip.OpDecrypt, input.IV, input.AAD, len(input.Ciphertext))
	if err != nil {
		return nil, err
	}
	defer cryptoengines.Close(cipher)
	plain, err := cipher.Decrypt(ctx, params, cryptoengines.CipherOut{Ciphertext: input.Ciphertext, IV: input.IV, Tag: input.Tag}, input.AAD)
	if err != nil {
		return nil, svc.cipherError(ctx, err, cipher.Ref().ID)
	}
	return &models.DecryptOutput{Plaintext: plain}, nil
}
