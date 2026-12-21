package cms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/entropy"
)

// SignedDataInput describes a CMS SignedData (RFC 5652) to be produced with a
// single signer identified by its subjectKeyIdentifier.
type SignedDataInput struct {
	// EContentType is the eContentType of the encapsulated content (e.g.
	// OIDKeyPackage() for an AsymmetricKeyPackage).
	EContentType asn1.ObjectIdentifier
	// EContent holds the bytes to encapsulate and sign.
	EContent []byte
	// SignerCert is the signing certificate. It is embedded in
	// SignedData.certificates and its SubjectKeyId identifies the SignerInfo, so
	// it MUST carry a SubjectKeyId.
	SignerCert *x509.Certificate
	// Chain are the intermediate/root certificates completing SignerCert's chain;
	// they are included in SignedData.certificates so the recipient can validate
	// the signer up to a trust anchor. May be empty.
	Chain []*x509.Certificate
	// Signer is SignerCert's private key, used to sign the SignedData.
	Signer crypto.Signer
}

// BuildSignedData produces the DER of a CMS SignedData wrapping in.EContent,
// signed by in.Signer.
//
// It follows the RFC 9483 §4.1.6 profile: SignerInfo version 3 with a
// subjectKeyIdentifier sid; signedAttrs carrying id-contentType (= EContentType)
// and id-messageDigest (= SHA-256 over the eContent); and, per RFC 5652 §5.4, a
// signature computed over the DER of signedAttrs re-tagged as a UNIVERSAL SET
// OF — not the IMPLICIT [0] wire encoding, and not the EncapsulatedContentInfo.
func BuildSignedData(in SignedDataInput) ([]byte, error) {
	if in.EContent == nil {
		return nil, fmt.Errorf("cms: SignedData EContent is required")
	}
	if in.SignerCert == nil || in.Signer == nil {
		return nil, fmt.Errorf("cms: SignerCert and Signer are required")
	}
	if len(in.SignerCert.SubjectKeyId) == 0 {
		return nil, fmt.Errorf("cms: signer certificate has no SubjectKeyId")
	}

	sigAlg, err := signatureAlgorithmFor(in.Signer, in.SignerCert)
	if err != nil {
		return nil, err
	}
	contentType, err := asn1.Marshal(in.EContentType)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(in.EContent)
	attrs := []Attribute{
		{Type: oidContentType, Values: []asn1.RawValue{{FullBytes: contentType}}},
		{Type: oidMessageDigest, Values: []asn1.RawValue{{Tag: asn1.TagOctetString, Bytes: digest[:]}}},
	}
	signedAttrsForSigning, err := asn1.MarshalWithParams(attrs, "set")
	if err != nil {
		return nil, fmt.Errorf("cms: marshal signed attributes: %w", err)
	}
	h := sha256.Sum256(signedAttrsForSigning)
	signature, err := in.Signer.Sign(entropy.New(context.Background()), h[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("cms: sign: %w", err)
	}

	si := SignerInfo{
		Version:            3,
		SID:                asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: in.SignerCert.SubjectKeyId},
		DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: oidSHA256},
		SignedAttrs:        attrs,
		SignatureAlgorithm: sigAlg,
		Signature:          signature,
	}
	certs := []asn1.RawValue{{FullBytes: in.SignerCert.Raw}}
	for _, cert := range in.Chain {
		if cert != nil {
			certs = append(certs, asn1.RawValue{FullBytes: cert.Raw})
		}
	}
	sd := SignedData{
		Version:          3,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{si.DigestAlgorithm},
		EncapContentInfo: EncapsulatedContentInfo{EContentType: in.EContentType, EContent: in.EContent},
		Certificates:     certs,
		SignerInfos:      []SignerInfo{si},
	}
	return sd.MarshalDER()
}

func signatureAlgorithmFor(signer crypto.Signer, cert *x509.Certificate) (pkix.AlgorithmIdentifier, error) {
	pub := signer.Public()
	key, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(cert.PublicKey) || len(cert.Raw) == 0 {
		return pkix.AlgorithmIdentifier{}, fmt.Errorf("cms: signer does not match certificate")
	}
	switch pub.(type) {
	case *rsa.PublicKey:
		// RSA carries an explicit NULL parameter (RFC 4055 / RFC 3370).
		return pkix.AlgorithmIdentifier{Algorithm: oidSHA256WithRSA, Parameters: asn1.NullRawValue}, nil
	case *ecdsa.PublicKey:
		return pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256}, nil
	default:
		return pkix.AlgorithmIdentifier{}, fmt.Errorf("cms: unsupported signer key type %T", signer.Public())
	}
}
