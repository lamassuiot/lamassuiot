package cryptoengines

import (
	"crypto/x509"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

// signingOperations are the operations an engine of signing keys does for each key type and size it supports.
var signingOperations = []kmip.Operation{kmip.OpCreateKeyPair, kmip.OpRegister, kmip.OpSign, kmip.OpDestroy}

// SigningCapabilities derives the capabilities of an engine of RSA and ECDSA signing keys from the key types and sizes
// it declares: Create Key Pair, Register, Sign and Destroy for each. Key types other than RSA and ECDSA are skipped.
func SigningCapabilities(info models.CryptoEngineInfo) Capabilities {
	caps := Capabilities{}
	for _, kt := range info.SupportedKeyTypes {
		var alg kmip.CryptographicAlgorithm
		switch x509.PublicKeyAlgorithm(kt.Type) {
		case x509.RSA:
			alg = kmip.RSA
		case x509.ECDSA:
			alg = kmip.ECDSA
		default:
			continue
		}
		for _, op := range signingOperations {
			caps.Items = append(caps.Items, Capability{Operation: op, Algorithm: alg, Lengths: kt.Sizes})
		}
	}
	return caps
}
