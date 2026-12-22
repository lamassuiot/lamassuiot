package cms

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
)

const contentEncryptionKeyLen = 32

// SignedData is the CMS signed-data content (RFC 5652 §5.1).
type SignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo EncapsulatedContentInfo
	Certificates     []asn1.RawValue `asn1:"optional,set,tag:0"`
	CRLs             []asn1.RawValue `asn1:"optional,set,tag:1"`
	SignerInfos      []SignerInfo    `asn1:"set"`
}

// EncapsulatedContentInfo holds the signed bytes. A nil EContent denotes
// detached content, while a non-nil empty slice denotes an empty payload.
type EncapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,optional,tag:0"`
}

// SignerInfo describes a signer identified by issuer and serial number or SKI.
type SignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        []Attribute `asn1:"optional,set,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      []Attribute `asn1:"optional,set,tag:1"`
}

// Attribute holds a set of values whose syntax depends on Type.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// EnvelopedData is the CMS enveloped-data content (RFC 5652 §6.1).
// RecipientInfos holds each complete RecipientInfo CHOICE, including its tag.
type EnvelopedData struct {
	Version              int
	OriginatorInfo       asn1.RawValue   `asn1:"optional,tag:0"`
	RecipientInfos       []asn1.RawValue `asn1:"set"`
	EncryptedContentInfo EncryptedContentInfo
	UnprotectedAttrs     []Attribute `asn1:"optional,set,tag:1"`
}

// EncryptedContentInfo identifies the encrypted content and algorithm.
type EncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           []byte `asn1:"optional,tag:0"`
}

// KeyTransRecipientInfo is the untagged key transport choice (RFC 5652 §6.2.1).
type KeyTransRecipientInfo struct {
	Version                int
	RID                    asn1.RawValue
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}

// KeyAgreeRecipientInfo is the implicitly tagged [1] key agreement choice
// (RFC 5652 §6.2.2). Originator includes its explicit [0] wrapper.
type KeyAgreeRecipientInfo struct {
	Version                int
	Originator             asn1.RawValue `asn1:"explicit,tag:0"`
	UKM                    []byte        `asn1:"explicit,optional,tag:1"`
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	RecipientEncryptedKeys []RecipientEncryptedKey
}

// RecipientEncryptedKey pairs a recipient identifier with its wrapped key.
type RecipientEncryptedKey struct {
	RID          asn1.RawValue
	EncryptedKey []byte
}

// IssuerAndSerialNumber is the ASN.1 certificate identifier (RFC 5652 §10.2.4).
type IssuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

// IssuerAndSerial overrides the default recipient identifier in EnvelopedDataInput.
// IssuerDER is the complete DER encoding of an X.501 Name.
type IssuerAndSerial struct {
	IssuerDER []byte
	Serial    *big.Int
}

// RSAES-OAEP with explicit hash and MGF, and the default empty label. The
// builder omits PSourceFunc; decryption also accepts it as id-pSpecified with
// an empty P (RFC 4055 §4.1).
type rsaesOAEPParams struct {
	HashFunc    pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	MaskGenFunc pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
	PSourceFunc pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:2"`
}
