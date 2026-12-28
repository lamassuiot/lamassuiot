package cms

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/entropy"
)

// EnvelopedDataInput describes a CMS EnvelopedData (RFC 5652) delivering
// Content, confidentiality-protected, to RecipientCert's public key. The
// technique is derived from the recipient key type: RSA → ktri (key transport),
// ECDSA → kari (ECDH key agreement, which additionally requires OriginatorKey
// and OriginatorCert).
type EnvelopedDataInput struct {
	// Content is the DER (or arbitrary bytes) to encrypt.
	Content []byte
	// ContentType is the EncryptedContentInfo contentType describing Content
	// (e.g. OIDSignedData() when Content is a SignedData, OIDData() for a bare
	// certificate or nonce).
	ContentType asn1.ObjectIdentifier

	// RecipientCert is the credential the CEK is protected to. Its public key
	// encrypts (KTRI) or derives (KARI) the CEK and its IssuerAndSerialNumber /
	// subjectKeyIdentifier identifies the recipient in the RecipientInfo.
	RecipientCert *x509.Certificate

	// OriginatorKey is the static EC key-agreement private key used as the CMS
	// originator for KARI (its certificate is what the recipient runs ECDH
	// against). Required for KARI, ignored for KTRI.
	OriginatorKey *ecdsa.PrivateKey
	// OriginatorCert identifies the KARI originator by subjectKeyIdentifier.
	// The recipient must supply it in extraCerts during decryption.
	OriginatorCert *x509.Certificate

	// RecipientIDOverride, when non-nil, overrides the RecipientInfo identifier
	// with the IssuerAndSerialNumber CHOICE carrying these values instead of the
	// recipient certificate's SubjectKeyIdentifier (see IssuerAndSerial).
	RecipientIDOverride *IssuerAndSerial
}

// BuildEnvelopedData produces the DER of a CMS EnvelopedData delivering
// in.Content to in.RecipientCert's public key.
func BuildEnvelopedData(in EnvelopedDataInput) ([]byte, error) {
	if in.RecipientCert == nil {
		return nil, fmt.Errorf("cms: RecipientCert is required")
	}

	technique, err := TechniqueFor(in.RecipientCert.PublicKey)
	if err != nil {
		return nil, err
	}

	// 1. Fresh CEK + AES-256-CBC encryption of the content.
	cek := make([]byte, contentEncryptionKeyLen)
	if _, err := io.ReadFull(entropy.New(context.Background()), cek); err != nil {
		return nil, fmt.Errorf("cms: generate content encryption key: %w", err)
	}
	encContentInfo, err := encryptContent(cek, in.Content, in.ContentType)
	if err != nil {
		return nil, fmt.Errorf("cms: encrypt content: %w", err)
	}

	// 2. RecipientInfo delivering the CEK.
	var recipInfoDER []byte
	switch technique {
	case TechniqueKeyTransport:
		recipInfoDER, err = buildKTRI(in, cek)
	case TechniqueKeyAgreement:
		recipInfoDER, err = buildKARI(in, cek)
	}
	if err != nil {
		return nil, fmt.Errorf("cms: build %s recipientInfo: %w", technique, err)
	}

	// The single recipient uses version 0 only for key transport with
	// issuerAndSerialNumber (RFC 5652 §6.1).
	version := 2
	if technique == TechniqueKeyTransport && (in.RecipientIDOverride != nil || len(in.RecipientCert.SubjectKeyId) == 0) {
		version = 0
	}
	env := EnvelopedData{
		Version:              version,
		RecipientInfos:       []asn1.RawValue{{FullBytes: recipInfoDER}},
		EncryptedContentInfo: encContentInfo,
	}
	return env.MarshalDER()
}

// encryptContent AES-256-CBC-encrypts plaintext under cek and returns the
// EncryptedContentInfo (contentType, algorithm AES-256-CBC with the IV in
// parameters, and the ciphertext in the IMPLICIT [0] field).
func encryptContent(cek, plaintext []byte, contentType asn1.ObjectIdentifier) (EncryptedContentInfo, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return EncryptedContentInfo{}, fmt.Errorf("new AES cipher: %w", err)
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(entropy.New(context.Background()), iv); err != nil {
		return EncryptedContentInfo{}, fmt.Errorf("generate IV: %w", err)
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	ivParam, err := asn1.Marshal(iv) // AES-CBC parameters ::= OCTET STRING (the IV)
	if err != nil {
		return EncryptedContentInfo{}, fmt.Errorf("marshal IV: %w", err)
	}
	return EncryptedContentInfo{
		ContentType: contentType,
		ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidAES256CBC,
			Parameters: asn1.RawValue{FullBytes: ivParam},
		},
		EncryptedContent: ciphertext,
	}, nil
}

// pkcs7Pad appends PKCS#7 padding so the result is a whole number of blockSize
// blocks (RFC 5652 §6.3).
func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

// buildKTRI builds a KeyTransRecipientInfo (RFC 5652 §6.2.1) that RSA-OAEP
// encrypts the CEK to the recipient's key-transport public key. Returned DER is
// the untagged ktri alternative of the RecipientInfo CHOICE.
//
// RSAES-OAEP (RFC 9481, RFC 8017 §7.1), not the legacy PKCS#1 v1.5 encryption
// scheme, is mandatory here: PKCS#1 v1.5 encryption is vulnerable to
// Bleichenbacher/ROBOT-style padding-oracle attacks, which is precisely why
// CMP key transport specifies OAEP instead.
func buildKTRI(in EnvelopedDataInput, cek []byte) ([]byte, error) {
	rsaPub, ok := in.RecipientCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("recipient key is %T, not RSA", in.RecipientCert.PublicKey)
	}
	// label=nil selects the default empty pSourceFunc (pSpecifiedEmpty),
	// matching the omitted pSourceFunc in rsaOAEPKeyEncryptionAlgorithm below.
	encKey, err := rsa.EncryptOAEP(sha256.New(), entropy.New(context.Background()), rsaPub, cek, nil)
	if err != nil {
		return nil, fmt.Errorf("RSA-OAEP encrypt CEK: %w", err)
	}
	keyEncAlg, err := rsaOAEPKeyEncryptionAlgorithm()
	if err != nil {
		return nil, fmt.Errorf("build RSAES-OAEP-params: %w", err)
	}

	// RecipientIdentifier: an explicit override always uses the
	// IssuerAndSerialNumber CHOICE (version 0). Otherwise a recipient cert with
	// a subjectKeyIdentifier uses the subjectKeyIdentifier CHOICE (which forces
	// ktri version 2); IssuerAndSerialNumber (version 0) is the fallback.
	var rid asn1.RawValue
	version := 0
	if in.RecipientIDOverride != nil {
		rid, err = marshalIssuerAndSerialRID(in.RecipientIDOverride)
	} else {
		rid, version, err = recipientIdentifier(in.RecipientCert)
	}
	if err != nil {
		return nil, err
	}
	ktri := KeyTransRecipientInfo{
		Version:                version,
		RID:                    rid,
		KeyEncryptionAlgorithm: keyEncAlg,
		EncryptedKey:           encKey,
	}
	return asn1.Marshal(ktri)
}

// rsaOAEPKeyEncryptionAlgorithm builds the ktri KeyEncryptionAlgorithm
// AlgorithmIdentifier for RSAES-OAEP with SHA-256 as both the OAEP hash and the
// MGF1 hash (RFC 8017 §A.2.1, RFC 4055 §4.1).
func rsaOAEPKeyEncryptionAlgorithm() (pkix.AlgorithmIdentifier, error) {
	sha256AlgID, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidSHA256})
	if err != nil {
		return pkix.AlgorithmIdentifier{}, err
	}
	paramsDER, err := asn1.Marshal(rsaesOAEPParams{
		HashFunc: pkix.AlgorithmIdentifier{Algorithm: oidSHA256},
		MaskGenFunc: pkix.AlgorithmIdentifier{
			Algorithm:  oidMGF1,
			Parameters: asn1.RawValue{FullBytes: sha256AlgID},
		},
	})
	if err != nil {
		return pkix.AlgorithmIdentifier{}, err
	}
	return pkix.AlgorithmIdentifier{
		Algorithm:  oidRSAESOAEP,
		Parameters: asn1.RawValue{FullBytes: paramsDER},
	}, nil
}

// marshalIssuerAndSerialRID encodes an IssuerAndSerialNumber CHOICE (untagged
// SEQUENCE, RFC 5652 §6.2.1/§10.2.4) from an explicit override.
func marshalIssuerAndSerialRID(ovr *IssuerAndSerial) (asn1.RawValue, error) {
	if ovr.Serial == nil {
		return asn1.RawValue{}, fmt.Errorf("cms: recipient serial number is required")
	}
	var issuer asn1.RawValue
	if err := decodeDER(ovr.IssuerDER, &issuer); err != nil || issuer.Class != asn1.ClassUniversal || issuer.Tag != asn1.TagSequence || !issuer.IsCompound {
		return asn1.RawValue{}, fmt.Errorf("cms: invalid issuer name")
	}
	isnDER, err := asn1.Marshal(IssuerAndSerialNumber{
		Issuer:       issuer,
		SerialNumber: ovr.Serial,
	})
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: isnDER}, nil
}

// recipientIdentifier builds the ktri RecipientIdentifier CHOICE for cert and
// returns it together with the KeyTransRecipientInfo version it implies:
// subjectKeyIdentifier [0] (version 2) when the cert has an SKI, else
// IssuerAndSerialNumber (version 0).
func recipientIdentifier(cert *x509.Certificate) (asn1.RawValue, int, error) {
	if len(cert.SubjectKeyId) > 0 {
		// subjectKeyIdentifier [0] IMPLICIT SubjectKeyIdentifier (OCTET STRING).
		return asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: cert.SubjectKeyId,
		}, 2, nil
	}
	rid, err := marshalIssuerAndSerialRID(&IssuerAndSerial{IssuerDER: cert.RawIssuer, Serial: cert.SerialNumber})
	if err != nil {
		return asn1.RawValue{}, 0, err
	}
	return rid, 0, nil
}

// buildKARI builds a KeyAgreeRecipientInfo: static ECDH between the originator
// key and the recipient's EC key-agreement public key, ANSI-X9.63 KDF (SHA-256)
// to a 256-bit KEK, then RFC 3394 AES-256 key wrap of the CEK. Returned DER is
// the IMPLICIT [1] kari alternative of the RecipientInfo CHOICE.
func buildKARI(in EnvelopedDataInput, cek []byte) ([]byte, error) {
	if in.OriginatorKey == nil || in.OriginatorCert == nil {
		return nil, fmt.Errorf("kari requires OriginatorKey and OriginatorCert")
	}
	eePub, ok := in.RecipientCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("recipient key is %T, not ECDSA", in.RecipientCert.PublicKey)
	}

	if !in.OriginatorKey.PublicKey.Equal(in.OriginatorCert.PublicKey) {
		return nil, fmt.Errorf("cms: originator key does not match certificate")
	}
	if len(in.OriginatorCert.SubjectKeyId) == 0 {
		return nil, fmt.Errorf("kari originator certificate has no SubjectKeyId")
	}
	kek, err := deriveKEK(in.OriginatorKey, eePub)
	if err != nil {
		return nil, err
	}
	wrapped, err := aesKeyWrap(kek, cek)
	if err != nil {
		return nil, fmt.Errorf("AES key wrap: %w", err)
	}

	// keyEncryptionAlgorithm: dhSinglePass-stdDH-sha256kdf-scheme with the
	// KeyWrapAlgorithm (aes256-wrap) as parameters.
	kwAlg, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidAES256Wrap})
	if err != nil {
		return nil, err
	}

	ski := in.OriginatorCert.SubjectKeyId

	// originator [0] EXPLICIT OriginatorIdentifierOrKey, chosen as
	// subjectKeyIdentifier [0] IMPLICIT SubjectKeyIdentifier (OCTET STRING).
	origSKIChoice, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: ski,
	})
	if err != nil {
		return nil, err
	}
	// Key agreement wraps the recipient SKI in a RecipientKeyIdentifier.
	var recipRID asn1.RawValue
	switch {
	case in.RecipientIDOverride != nil:
		recipRID, err = marshalIssuerAndSerialRID(in.RecipientIDOverride)
	case len(in.RecipientCert.SubjectKeyId) == 0:
		recipRID, _, err = recipientIdentifier(in.RecipientCert)
	default:
		var encoded []byte
		encoded, err = asn1.Marshal(in.RecipientCert.SubjectKeyId)
		recipRID = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: encoded}
	}
	if err != nil {
		return nil, err
	}

	kari := KeyAgreeRecipientInfo{
		Version:    3,
		Originator: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: origSKIChoice},
		KeyEncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidDHSinglePassStdDHSHA256,
			Parameters: asn1.RawValue{FullBytes: kwAlg},
		},
		RecipientEncryptedKeys: []RecipientEncryptedKey{{
			RID:          recipRID,
			EncryptedKey: wrapped,
		}},
	}
	return asn1.MarshalWithParams(kari, "tag:1")
}
