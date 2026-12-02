package services

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
)

type certSignerImpl struct {
	sdk      services.KMSService
	cert     *x509.Certificate
	engineID string
	keyID    string
	ctx      context.Context
	usage    kmip.UsageMask
}

// NewCertificateSigner signs with the key of cert for usage (see NewKMSCryptoSigner).
func NewCertificateSigner(ctx context.Context, cert *models.Certificate, kmsSDK services.KMSService, usage kmip.UsageMask) crypto.Signer {
	x509Cert := (*x509.Certificate)(cert.Certificate)

	return &certSignerImpl{
		ctx:      ctx,
		sdk:      kmsSDK,
		cert:     x509Cert,
		engineID: cert.EngineID,
		keyID:    cert.KeyID,
		usage:    usage,
	}
}

func (s *certSignerImpl) Public() crypto.PublicKey {
	return s.cert.PublicKey
}

func (s *certSignerImpl) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	key, err := findCertificateKey(s.ctx, s.sdk, s.cert.PublicKey, s.engineID, s.keyID)
	if err != nil {
		return nil, err
	}

	kmsSigner := NewKMSCryptoSigner(s.ctx, *key, s.sdk, s.usage)
	return kmsSigner.Sign(rand, digest, opts)
}

// findCertificateKey returns the KMS key of a certificate. A certificate references its key by id. That id stops
// addressing a key that can sign when the key had only its public key and its private key was imported since: the pair
// is a key under the id of its private object, and the certificate still references the public one (C2, D7). Such a
// key, and a certificate stored before it recorded its key, are found by public key instead.
func findCertificateKey(ctx context.Context, kms services.KMSService, pub crypto.PublicKey, engineID, keyID string) (*models.Key, error) {
	if keyID != "" {
		key, err := kms.GetKey(ctx, services.GetKeyInput{Identifier: keyID})
		switch {
		case err == nil && key.HasPrivateKey:
			return key, nil
		case err != nil && !errors.Is(err, errs.ErrKeyNotFound):
			return nil, err
		}
		if key := discoverCertificateKey(ctx, logrus.NewEntry(logrus.StandardLogger()), kms, pub, engineID); key != nil {
			return key, nil
		}
		return nil, errs.ErrKeyNotFound
	}

	keys, err := kms.GetKeysByPublicKey(ctx, services.GetKeysByPublicKeyInput{PublicKey: pub, EngineID: engineID})
	if err != nil {
		return nil, err
	}

	switch len(keys) {
	case 0:
		return nil, errs.ErrKeyNotFound
	case 1:
		return keys[0], nil
	default:
		return nil, errs.ErrKeyEngineRequired
	}
}

// discoverCertificateKey looks, in every crypto engine, for the private key of a certificate not yet
// linked to one. It prefers the requested engine, then the default one, then any engine holding it,
// and returns nil when there is none: a lookup failure only means the certificate stays keyless.
func discoverCertificateKey(ctx context.Context, lFunc *logrus.Entry, kms services.KMSService, pub crypto.PublicKey, preferredEngineID string) *models.Key {
	keys, err := kms.GetKeysByPublicKey(ctx, services.GetKeysByPublicKeyInput{PublicKey: pub})
	if err != nil {
		lFunc.Warnf("could not look up the certificate key in the KMS: %s", err)
		return nil
	}

	candidates := slices.DeleteFunc(keys, func(key *models.Key) bool { return !key.HasPrivateKey })
	if len(candidates) == 0 {
		return nil
	}
	slices.SortFunc(candidates, func(a, b *models.Key) int { return strings.Compare(a.EngineID, b.EngineID) })

	inEngine := func(engineID string) *models.Key {
		if i := slices.IndexFunc(candidates, func(key *models.Key) bool { return key.EngineID == engineID }); i >= 0 {
			return candidates[i]
		}
		return nil
	}

	if preferredEngineID != "" {
		if key := inEngine(preferredEngineID); key != nil {
			return key
		}
	}

	chosen := candidates[0]
	if engines, err := kms.GetCryptoEngineProvider(ctx); err != nil {
		lFunc.Warnf("could not get the default crypto engine: %s", err)
	} else {
		for _, engine := range engines {
			if engine.Default {
				if key := inEngine(engine.ID); key != nil {
					chosen = key
				}
				break
			}
		}
	}

	if preferredEngineID != "" {
		lFunc.Warnf("the key is not in crypto engine %s, linking the copy in crypto engine %s", preferredEngineID, chosen.EngineID)
	}
	return chosen
}

// certificateKey returns the key a certificate references, as it is: also a key with its public key only, and never
// another engine's copy of the same key material. A certificate that references the public half of a pair completed by
// a later import (not a key of its own, D7) gets that pair: the copy whose public key object it references. A
// certificate stored before it recorded its key is found by public key in its engine. Deleting a CA's key and
// answering for a certificate's key use it; signing uses findCertificateKey, where any copy that can sign will do.
func certificateKey(ctx context.Context, kms services.KMSService, pub crypto.PublicKey, engineID, keyID string) (*models.Key, error) {
	if keyID == "" {
		return findCertificateKey(ctx, kms, pub, engineID, keyID)
	}
	key, err := kms.GetKey(ctx, services.GetKeyInput{Identifier: keyID})
	if !errors.Is(err, errs.ErrKeyNotFound) {
		return key, err
	}
	copies, err := kms.GetKeysByPublicKey(ctx, services.GetKeysByPublicKeyInput{PublicKey: pub})
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(copies, func(k *models.Key) bool { return k.PublicKeyID == keyID }); i >= 0 {
		return copies[i], nil
	}
	return nil, errs.ErrKeyNotFound
}
