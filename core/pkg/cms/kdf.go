package cms

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// deriveKEK uses static ECDH and the X9.63 KDF with ECC-CMS-SharedInfo
// (RFC 5753 §7.2). AES-256 wrap requires one SHA-256 block.
func deriveKEK(private *ecdsa.PrivateKey, public *ecdsa.PublicKey) ([]byte, error) {
	priv, err := private.ECDH()
	if err != nil {
		return nil, fmt.Errorf("cms: convert private key to ECDH: %w", err)
	}
	pub, err := public.ECDH()
	if err != nil {
		return nil, fmt.Errorf("cms: convert public key to ECDH: %w", err)
	}
	z, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("cms: derive shared secret: %w", err)
	}
	info, err := asn1.Marshal(struct {
		KeyInfo     pkix.AlgorithmIdentifier
		SuppPubInfo []byte `asn1:"explicit,tag:2"`
	}{
		KeyInfo:     pkix.AlgorithmIdentifier{Algorithm: oidAES256Wrap},
		SuppPubInfo: []byte{0, 0, 1, 0}, // 256 bits, big endian
	})
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(z)
	h.Write([]byte{0, 0, 0, 1}) // first block
	h.Write(info)
	return h.Sum(nil), nil
}
