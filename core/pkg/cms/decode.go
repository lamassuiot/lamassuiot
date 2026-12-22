package cms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"time"
)

// DecryptEnvelopedData decrypts a CMS EnvelopedData (RFC 5652) with the
// recipient's private key, returning the plaintext content and its content
// type. It supports ktri (RSA-OAEP key transport) and kari (ECDH key
// agreement); for kari the originator certificate is located in extraCerts by
// its subjectKeyIdentifier.
func DecryptEnvelopedData(der []byte, recipient crypto.Signer, extraCerts []*x509.Certificate) (content []byte, contentType asn1.ObjectIdentifier, err error) {
	envelope, err := ParseEnvelopedData(der)
	if err != nil {
		return nil, nil, err
	}
	if len(envelope.RecipientInfos) != 1 {
		return nil, nil, fmt.Errorf("cms: expected one RecipientInfo")
	}
	recipientInfo := envelope.RecipientInfos[0]
	var cek []byte
	switch {
	case recipientInfo.Class == asn1.ClassUniversal && recipientInfo.Tag == asn1.TagSequence:
		cek, err = decryptKTRI(recipientInfo.FullBytes, recipient)
	case recipientInfo.Class == asn1.ClassContextSpecific && recipientInfo.Tag == 1:
		cek, err = decryptKARI(recipientInfo, recipient, extraCerts)
	default:
		err = fmt.Errorf("unsupported RecipientInfo class=%d tag=%d", recipientInfo.Class, recipientInfo.Tag)
	}
	if err != nil {
		return nil, nil, err
	}
	content, err = decryptContent(envelope.EncryptedContentInfo, cek)
	if err != nil {
		return nil, nil, err
	}
	return content, envelope.EncryptedContentInfo.ContentType, nil
}

func decryptKTRI(der []byte, recipient crypto.Signer) ([]byte, error) {
	key, ok := recipient.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("ktri requires an RSA private key, got %T", recipient)
	}
	var info KeyTransRecipientInfo
	if err := decodeDER(der, &info); err != nil {
		return nil, fmt.Errorf("decode ktri: %w", err)
	}
	if !info.KeyEncryptionAlgorithm.Algorithm.Equal(oidRSAESOAEP) {
		return nil, fmt.Errorf("unsupported key transport algorithm %s", info.KeyEncryptionAlgorithm.Algorithm)
	}
	var params rsaesOAEPParams
	if err := decodeDER(info.KeyEncryptionAlgorithm.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("decode RSAES-OAEP parameters: %w", err)
	}
	if !params.HashFunc.Algorithm.Equal(oidSHA256) || !params.MaskGenFunc.Algorithm.Equal(oidMGF1) {
		return nil, fmt.Errorf("RSAES-OAEP must use SHA-256 and MGF1")
	}
	if params.PSourceFunc.Algorithm != nil {
		var p []byte
		if !params.PSourceFunc.Algorithm.Equal(oidPSpecified) || decodeDER(params.PSourceFunc.Parameters.FullBytes, &p) != nil || len(p) != 0 {
			return nil, fmt.Errorf("RSAES-OAEP pSourceFunc must be id-pSpecified with an empty label")
		}
	}
	var mgfHash pkix.AlgorithmIdentifier
	if err := decodeDER(params.MaskGenFunc.Parameters.FullBytes, &mgfHash); err != nil || !mgfHash.Algorithm.Equal(oidSHA256) {
		return nil, fmt.Errorf("RSAES-OAEP MGF1 must use SHA-256")
	}
	cek, err := rsa.DecryptOAEP(sha256.New(), nil, key, info.EncryptedKey, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt content-encryption key: %w", err)
	}
	return cek, nil
}

func decryptKARI(raw asn1.RawValue, recipient crypto.Signer, extraCerts []*x509.Certificate) ([]byte, error) {
	key, ok := recipient.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("kari requires an ECDSA private key, got %T", recipient)
	}
	var info KeyAgreeRecipientInfo
	if err := decodeDERWithParams(raw.FullBytes, &info, "tag:1"); err != nil {
		return nil, fmt.Errorf("decode kari: %w", err)
	}
	if info.Version != 3 || info.UKM != nil {
		return nil, fmt.Errorf("cms: expected KARI version 3 without UKM")
	}
	if !info.KeyEncryptionAlgorithm.Algorithm.Equal(oidDHSinglePassStdDHSHA256) {
		return nil, fmt.Errorf("unsupported key agreement algorithm %s", info.KeyEncryptionAlgorithm.Algorithm)
	}
	var wrapAlgorithm pkix.AlgorithmIdentifier
	if err := decodeDER(info.KeyEncryptionAlgorithm.Parameters.FullBytes, &wrapAlgorithm); err != nil || !wrapAlgorithm.Algorithm.Equal(oidAES256Wrap) {
		return nil, fmt.Errorf("kari must use AES-256 key wrap")
	}
	if len(info.RecipientEncryptedKeys) != 1 || len(info.RecipientEncryptedKeys[0].EncryptedKey) != contentEncryptionKeyLen+8 {
		return nil, fmt.Errorf("kari must contain exactly one encrypted key")
	}
	originatorCert, err := findOriginator(info.Originator, extraCerts)
	if err != nil {
		return nil, err
	}
	originatorPublic, ok := originatorCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("kari originator key is %T, not ECDSA", originatorCert.PublicKey)
	}
	kek, err := deriveKEK(key, originatorPublic)
	if err != nil {
		return nil, err
	}
	return aesKeyUnwrap(kek, info.RecipientEncryptedKeys[0].EncryptedKey)
}

func findOriginator(originator asn1.RawValue, certs []*x509.Certificate) (*x509.Certificate, error) {
	var choice asn1.RawValue
	if err := decodeDER(originator.Bytes, &choice); err != nil {
		return nil, fmt.Errorf("decode kari originator: %w", err)
	}
	if choice.Class != asn1.ClassContextSpecific || choice.Tag != 0 || choice.IsCompound || len(choice.Bytes) == 0 {
		return nil, fmt.Errorf("unsupported kari originator identifier")
	}
	for _, cert := range certs {
		if cert != nil && bytes.Equal(cert.SubjectKeyId, choice.Bytes) {
			return cert, nil
		}
	}
	return nil, fmt.Errorf("kari originator certificate is missing from extraCerts")
}

func decryptContent(info EncryptedContentInfo, cek []byte) ([]byte, error) {
	if !info.ContentEncryptionAlgorithm.Algorithm.Equal(oidAES256CBC) {
		return nil, fmt.Errorf("unsupported content encryption algorithm %s", info.ContentEncryptionAlgorithm.Algorithm)
	}
	var iv []byte
	if err := decodeDER(info.ContentEncryptionAlgorithm.Parameters.FullBytes, &iv); err != nil {
		return nil, fmt.Errorf("decode AES-CBC IV: %w", err)
	}
	if len(cek) != contentEncryptionKeyLen {
		return nil, fmt.Errorf("cms: expected a 256-bit content key")
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	if len(iv) != block.BlockSize() || len(info.EncryptedContent) == 0 || len(info.EncryptedContent)%block.BlockSize() != 0 {
		return nil, fmt.Errorf("invalid AES-CBC parameters")
	}
	plaintext := make([]byte, len(info.EncryptedContent))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, info.EncryptedContent)
	padding := int(plaintext[len(plaintext)-1])
	// Check a whole block regardless of the padding length.
	valid := subtle.ConstantTimeLessOrEq(1, padding) & subtle.ConstantTimeLessOrEq(padding, aes.BlockSize)
	for i := 1; i <= aes.BlockSize; i++ {
		match := subtle.ConstantTimeByteEq(plaintext[len(plaintext)-i], byte(padding))
		valid &= subtle.ConstantTimeSelect(subtle.ConstantTimeLessOrEq(i, padding), match, 1)
	}
	if valid != 1 {
		return nil, fmt.Errorf("cms: invalid PKCS#7 padding")
	}
	return plaintext[:len(plaintext)-padding], nil
}

// VerifyOptions controls VerifySignedData.
type VerifyOptions struct {
	// Roots is the trust anchor set the signer certificate is chain-validated
	// against. It is required unless InsecureSkipChainVerify is set.
	Roots *x509.CertPool
	// InsecureSkipChainVerify verifies the CMS signature against whatever
	// certificate the message carries, without checking that a trusted CA
	// issued it. Any self-signed certificate passes, so use it only in tests.
	// It cannot be combined with Roots.
	InsecureSkipChainVerify bool
	// CurrentTime is the reference time for chain validation (zero = now).
	CurrentTime time.Time
	// RequiredEKUs are extended-key-usage OIDs the signer certificate MUST carry
	// (e.g. id-kp-cmKGA for a KGA response). May be empty.
	RequiredEKUs []asn1.ObjectIdentifier
}

// VerifiedSignedData is the successfully-verified content of a CMS SignedData.
type VerifiedSignedData struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte
	SignerCert   *x509.Certificate
}

// VerifySignedData decodes a CMS SignedData (RFC 5652), locates the single
// SignerInfo's certificate (by SKI or issuer and serial, from the SignedData
// certificates plus extraCerts), enforces opts, validates the mandatory signed
// attributes (contentType matching the eContentType, and messageDigest over the
// eContent), and verifies the signature over the DER of signedAttrs re-tagged
// as a UNIVERSAL SET OF (RFC 5652 §5.4) — not the EncapsulatedContentInfo.
func VerifySignedData(der []byte, extraCerts []*x509.Certificate, opts VerifyOptions) (VerifiedSignedData, error) {
	if opts.InsecureSkipChainVerify && opts.Roots != nil {
		return VerifiedSignedData{}, fmt.Errorf("cms: Roots and InsecureSkipChainVerify are mutually exclusive")
	}
	if !opts.InsecureSkipChainVerify && opts.Roots == nil {
		return VerifiedSignedData{}, fmt.Errorf("cms: VerifyOptions.Roots is required to validate the signer certificate")
	}
	sd, err := ParseSignedData(der)
	if err != nil {
		return VerifiedSignedData{}, err
	}
	if sd.EncapContentInfo.EContent == nil {
		return VerifiedSignedData{}, fmt.Errorf("cms: detached content is unsupported")
	}
	if len(sd.DigestAlgorithms) != 1 || !sd.DigestAlgorithms[0].Algorithm.Equal(oidSHA256) {
		return VerifiedSignedData{}, fmt.Errorf("cms: expected SHA-256 digest")
	}
	if len(sd.SignerInfos) != 1 {
		return VerifiedSignedData{}, fmt.Errorf("SignedData must contain exactly one SignerInfo")
	}
	certs, err := parseCertificates(sd.Certificates)
	if err != nil {
		return VerifiedSignedData{}, err
	}
	certs = append(certs, extraCerts...)
	si := sd.SignerInfos[0]
	signerCert := findSignerCertificate(si, certs)
	if signerCert == nil {
		return VerifiedSignedData{}, fmt.Errorf("signer certificate is missing")
	}
	if err := validateSignerCertificate(signerCert, certs, opts); err != nil {
		return VerifiedSignedData{}, err
	}
	if err := validateSignedAttributes(si.SignedAttrs, sd.EncapContentInfo.EContentType, sd.EncapContentInfo.EContent); err != nil {
		return VerifiedSignedData{}, err
	}
	// RFC 5652 §5.4: the signature covers the DER of signedAttrs RE-TAGGED as a
	// UNIVERSAL SET OF, not the IMPLICIT [0] wire encoding and not
	// encapContentInfo.
	signedAttrsForSigning, err := asn1.MarshalWithParams(si.SignedAttrs, "set")
	if err != nil {
		return VerifiedSignedData{}, err
	}
	digest := sha256.Sum256(signedAttrsForSigning)
	if err := verifySignature(signerCert, si, digest[:]); err != nil {
		return VerifiedSignedData{}, err
	}
	return VerifiedSignedData{
		EContentType: sd.EncapContentInfo.EContentType,
		EContent:     sd.EncapContentInfo.EContent,
		SignerCert:   signerCert,
	}, nil
}

func parseCertificates(raw []asn1.RawValue) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, certRaw := range raw {
		cert, err := x509.ParseCertificate(certRaw.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func findSignerCertificate(si SignerInfo, certs []*x509.Certificate) *x509.Certificate {
	sid := si.SID
	switch si.Version {
	case 1:
		var id IssuerAndSerialNumber
		if err := decodeDER(sid.FullBytes, &id); err != nil {
			return nil
		}
		for _, cert := range certs {
			if cert != nil && cert.SerialNumber != nil && cert.SerialNumber.Cmp(id.SerialNumber) == 0 && bytes.Equal(cert.RawIssuer, id.Issuer.FullBytes) {
				return cert
			}
		}
	case 3:
		if sid.Class != asn1.ClassContextSpecific || sid.Tag != 0 || sid.IsCompound || len(sid.Bytes) == 0 {
			return nil
		}
		for _, cert := range certs {
			if cert != nil && bytes.Equal(cert.SubjectKeyId, sid.Bytes) {
				return cert
			}
		}
	}
	return nil
}

func validateSignerCertificate(signer *x509.Certificate, certs []*x509.Certificate, opts VerifyOptions) error {
	// Read the extension once to cover both Go-defined EKUs and custom OIDs.
	var usages []asn1.ObjectIdentifier
	if len(opts.RequiredEKUs) > 0 {
		for _, ext := range signer.Extensions {
			if ext.Id.Equal(oidExtendedKeyUsage) {
				if err := decodeDER(ext.Value, &usages); err != nil {
					return err
				}
				break
			}
		}
	}
	for _, eku := range opts.RequiredEKUs {
		if !containsOID(usages, eku) {
			return fmt.Errorf("signer certificate lacks required extended key usage %s", eku)
		}
	}
	if opts.InsecureSkipChainVerify {
		return nil
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs {
		if cert != nil && !bytes.Equal(cert.Raw, signer.Raw) {
			intermediates.AddCert(cert)
		}
	}
	verifyOptions := x509.VerifyOptions{Roots: opts.Roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, CurrentTime: opts.CurrentTime}
	if _, err := signer.Verify(verifyOptions); err != nil {
		return fmt.Errorf("verify signer certificate: %w", err)
	}
	return nil
}

func validateSignedAttributes(attrs []Attribute, eContentType asn1.ObjectIdentifier, content []byte) error {
	digest := sha256.Sum256(content)
	foundType, foundDigest := false, false
	for _, attr := range attrs {
		switch {
		case attr.Type.Equal(oidContentType):
			var contentType asn1.ObjectIdentifier
			if foundType || len(attr.Values) != 1 || decodeDER(attr.Values[0].FullBytes, &contentType) != nil || !contentType.Equal(eContentType) {
				return fmt.Errorf("invalid contentType signed attribute")
			}
			foundType = true
		case attr.Type.Equal(oidMessageDigest):
			var value []byte
			if foundDigest || len(attr.Values) != 1 || decodeDER(attr.Values[0].FullBytes, &value) != nil || !bytes.Equal(value, digest[:]) {
				return fmt.Errorf("invalid messageDigest signed attribute")
			}
			foundDigest = true
		}
	}
	if !foundType || !foundDigest {
		return fmt.Errorf("SignedData lacks mandatory signed attributes")
	}
	return nil
}

func verifySignature(cert *x509.Certificate, info SignerInfo, digest []byte) error {
	if !info.DigestAlgorithm.Algorithm.Equal(oidSHA256) {
		return fmt.Errorf("unsupported digest algorithm %s", info.DigestAlgorithm.Algorithm)
	}
	switch publicKey := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		// OpenSSL also emits rsaEncryption with the digest specified separately.
		alg := info.SignatureAlgorithm.Algorithm
		if !alg.Equal(oidSHA256WithRSA) && !alg.Equal(oidRSAEncryption) {
			return fmt.Errorf("signature algorithm does not match RSA signer")
		}
		if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest, info.Signature); err != nil {
			return fmt.Errorf("verify RSA signature: %w", err)
		}
	case *ecdsa.PublicKey:
		if !info.SignatureAlgorithm.Algorithm.Equal(oidECDSAWithSHA256) || !ecdsa.VerifyASN1(publicKey, digest, info.Signature) {
			return fmt.Errorf("verify ECDSA signature: invalid signature")
		}
	default:
		return fmt.Errorf("unsupported signer public key type %T", publicKey)
	}
	return nil
}
