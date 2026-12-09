package cryptopolicy

import (
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
)

var hashSuffix = map[kmip.HashingAlgorithm]string{kmip.HashSHA256: "SHA_256", kmip.HashSHA384: "SHA_384", kmip.HashSHA512: "SHA_512"}

var rsaPKCS1 = map[kmip.DigitalSignatureAlgorithm]string{
	kmip.SigSHA256WithRSA: "SHA_256", kmip.SigSHA384WithRSA: "SHA_384", kmip.SigSHA512WithRSA: "SHA_512",
}

var ecdsaSig = map[kmip.DigitalSignatureAlgorithm]string{
	kmip.SigECDSAWithSHA256: "SHA_256", kmip.SigECDSAWithSHA384: "SHA_384", kmip.SigECDSAWithSHA512: "SHA_512",
}

// SignatureAlgorithm maps the parameters of a Sign or Signature Verify (§6.1.53, §6.1.54) on a key of algorithm keyAlg to
// the algorithm names the KMS signs with (RSASSA_PKCS1_V1_5_SHA_256, RSASSA_PSS_SHA_384, ECDSA_SHA_512, …). Without
// parameters: SHA-256, PKCS#1 v1.5 for RSA. SHA-1 is refused (high-level decision 9). Errors wrap ErrBadParameters.
func SignatureAlgorithm(p *kmip.CryptographicParameters, keyAlg kmip.CryptographicAlgorithm) (string, error) {
	var params kmip.CryptographicParameters
	if p != nil {
		params = *p
	}
	if len(params.Other) > 0 || params.BlockCipherMode != nil || params.RandomIV != nil || params.IVLength != nil ||
		params.TagLength != nil {
		return "", fmt.Errorf("%w: cipher parameters do not apply to a signature", ErrBadParameters)
	}
	if params.CryptographicAlgorithm != nil && *params.CryptographicAlgorithm != keyAlg &&
		!(isEC(keyAlg) && isEC(*params.CryptographicAlgorithm)) {
		return "", fmt.Errorf("%w: the parameters name %s for an %s key", ErrBadParameters, *params.CryptographicAlgorithm, keyAlg)
	}
	hash := "SHA_256"
	if params.HashingAlgorithm != nil {
		h, ok := hashSuffix[*params.HashingAlgorithm]
		if !ok {
			return "", fmt.Errorf("%w: hashing algorithm %s", ErrBadParameters, *params.HashingAlgorithm)
		}
		hash = h
	}

	switch {
	case keyAlg == kmip.RSA:
		if params.DigitalSignatureAlgorithm != nil {
			if *params.DigitalSignatureAlgorithm == kmip.SigRSASSAPSS {
				return "RSASSA_PSS_" + hash, nil
			}
			h, ok := rsaPKCS1[*params.DigitalSignatureAlgorithm]
			if !ok {
				return "", fmt.Errorf("%w: signature algorithm %s for an RSA key", ErrBadParameters, *params.DigitalSignatureAlgorithm)
			}
			return "RSASSA_PKCS1_V1_5_" + h, nil
		}
		padding := kmip.PaddingPKCS1v15
		if params.PaddingMethod != nil {
			padding = *params.PaddingMethod
		}
		switch padding {
		case kmip.PaddingPKCS1v15:
			return "RSASSA_PKCS1_V1_5_" + hash, nil
		case kmip.PaddingPSS:
			return "RSASSA_PSS_" + hash, nil
		}
		return "", fmt.Errorf("%w: padding %s for an RSA signature", ErrBadParameters, padding)
	case isEC(keyAlg):
		if params.PaddingMethod != nil {
			return "", fmt.Errorf("%w: ECDSA takes no padding", ErrBadParameters)
		}
		if params.DigitalSignatureAlgorithm != nil {
			h, ok := ecdsaSig[*params.DigitalSignatureAlgorithm]
			if !ok {
				return "", fmt.Errorf("%w: signature algorithm %s for an ECDSA key", ErrBadParameters, *params.DigitalSignatureAlgorithm)
			}
			return "ECDSA_" + h, nil
		}
		return "ECDSA_" + hash, nil
	}
	return "", fmt.Errorf("%w: %s keys do not sign", ErrBadParameters, keyAlg)
}

func isEC(alg kmip.CryptographicAlgorithm) bool { return alg == kmip.ECDSA || alg == kmip.EC }
