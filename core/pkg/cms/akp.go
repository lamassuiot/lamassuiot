package cms

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes []Attribute    `asn1:"optional,set,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

// MarshalAsymmetricKeyPackage returns a single-key RFC 5958 package with
// the public key included (v2). The returned DER contains private key material.
func MarshalAsymmetricKeyPackage(key crypto.Signer) ([]byte, error) {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("cms: marshal PKCS#8: %w", err)
	}
	var one oneAsymmetricKey
	if err := decodeDER(pkcs8, &one); err != nil {
		return nil, fmt.Errorf("cms: invalid PKCS#8 encoding: %w", err)
	}
	one.Version = 1
	one.PublicKey, err = publicKeyBits(key)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal([]oneAsymmetricKey{one})
}

// ParseAsymmetricKeyPackage reads one RFC 5958 key and checks that any
// included public key matches the private key.
func ParseAsymmetricKeyPackage(der []byte) (crypto.Signer, error) {
	var keys []oneAsymmetricKey
	if err := decodeDER(der, &keys); err != nil {
		return nil, fmt.Errorf("cms: decode AsymmetricKeyPackage: %w", err)
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("cms: expected one key in AsymmetricKeyPackage, got %d", len(keys))
	}
	one := keys[0]
	expectedVersion := 0
	if one.PublicKey.Bytes != nil {
		expectedVersion = 1
	}
	if one.Version != expectedVersion {
		return nil, fmt.Errorf("cms: invalid OneAsymmetricKey version")
	}
	// Convert the common fields to PKCS#8 v1 for crypto/x509.
	pub := one.PublicKey
	one.Version, one.PublicKey = 0, asn1.BitString{}
	pkcs8, err := asn1.Marshal(one)
	if err != nil {
		return nil, err
	}
	privateKey, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("cms: invalid private key: %w", err)
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("cms: private key type %T is not a crypto.Signer", privateKey)
	}
	if pub.Bytes != nil {
		expected, err := publicKeyBits(signer)
		if err != nil || expected.BitLength != pub.BitLength || !bytes.Equal(expected.Bytes, pub.Bytes) {
			return nil, fmt.Errorf("cms: public key does not match private key")
		}
	}
	return signer, nil
}

func publicKeyBits(key crypto.Signer) (asn1.BitString, error) {
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return asn1.BitString{}, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if err := decodeDER(der, &spki); err != nil {
		return asn1.BitString{}, err
	}
	return spki.PublicKey, nil
}
