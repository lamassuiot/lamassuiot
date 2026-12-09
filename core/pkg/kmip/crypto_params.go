package kmip

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// BlockCipherMode is the KMIP Block Cipher Mode enumeration (§11.5). Only the modes the KMS offers are named.
type BlockCipherMode uint32

const (
	ModeCBC BlockCipherMode = 0x01
	ModeECB BlockCipherMode = 0x02
	ModeGCM BlockCipherMode = 0x09
)

var blockCipherModeNames = map[BlockCipherMode]string{ModeCBC: "CBC", ModeECB: "ECB", ModeGCM: "GCM"}

func (v BlockCipherMode) String() string { return name(blockCipherModeNames, v) }

// ParseBlockCipherMode parses a KMIP name.
func ParseBlockCipherMode(s string) (BlockCipherMode, error) {
	return parse(blockCipherModeNames, s, "block cipher mode")
}

func (v BlockCipherMode) MarshalText() ([]byte, error) {
	return marshalName(blockCipherModeNames, v, "block cipher mode")
}

func (v *BlockCipherMode) UnmarshalText(b []byte) error {
	return unmarshalName(blockCipherModeNames, b, "block cipher mode", v)
}

// PaddingMethod is the KMIP Padding Method enumeration (§11.39). Only the methods the KMS uses are named.
type PaddingMethod uint32

const (
	PaddingNone     PaddingMethod = 0x01
	PaddingPKCS5    PaddingMethod = 0x03
	PaddingPKCS1v15 PaddingMethod = 0x08
	PaddingPSS      PaddingMethod = 0x0A
)

var paddingMethodNames = map[PaddingMethod]string{
	PaddingNone: "None", PaddingPKCS5: "PKCS5", PaddingPKCS1v15: "PKCS1V1_5", PaddingPSS: "PSS",
}

func (v PaddingMethod) String() string { return name(paddingMethodNames, v) }

// ParsePaddingMethod parses a KMIP name.
func ParsePaddingMethod(s string) (PaddingMethod, error) {
	return parse(paddingMethodNames, s, "padding method")
}

func (v PaddingMethod) MarshalText() ([]byte, error) {
	return marshalName(paddingMethodNames, v, "padding method")
}

func (v *PaddingMethod) UnmarshalText(b []byte) error {
	return unmarshalName(paddingMethodNames, b, "padding method", v)
}

// HashingAlgorithm is the KMIP Hashing Algorithm enumeration (§11.26). SHA-1 is named so that it can be refused.
type HashingAlgorithm uint32

const (
	HashSHA1   HashingAlgorithm = 0x04
	HashSHA256 HashingAlgorithm = 0x06
	HashSHA384 HashingAlgorithm = 0x07
	HashSHA512 HashingAlgorithm = 0x08
)

var hashingAlgorithmNames = map[HashingAlgorithm]string{
	HashSHA1: "SHA_1", HashSHA256: "SHA_256", HashSHA384: "SHA_384", HashSHA512: "SHA_512",
}

func (v HashingAlgorithm) String() string { return name(hashingAlgorithmNames, v) }

func (v HashingAlgorithm) MarshalText() ([]byte, error) {
	return marshalName(hashingAlgorithmNames, v, "hashing algorithm")
}

func (v *HashingAlgorithm) UnmarshalText(b []byte) error {
	return unmarshalName(hashingAlgorithmNames, b, "hashing algorithm", v)
}

// DigitalSignatureAlgorithm is the KMIP Digital Signature Algorithm enumeration (§11.18). The SHA-1 values are named so
// that they can be refused.
type DigitalSignatureAlgorithm uint32

const (
	SigSHA1WithRSA     DigitalSignatureAlgorithm = 0x03
	SigSHA256WithRSA   DigitalSignatureAlgorithm = 0x05
	SigSHA384WithRSA   DigitalSignatureAlgorithm = 0x06
	SigSHA512WithRSA   DigitalSignatureAlgorithm = 0x07
	SigRSASSAPSS       DigitalSignatureAlgorithm = 0x08
	SigECDSAWithSHA1   DigitalSignatureAlgorithm = 0x0C
	SigECDSAWithSHA256 DigitalSignatureAlgorithm = 0x0E
	SigECDSAWithSHA384 DigitalSignatureAlgorithm = 0x0F
	SigECDSAWithSHA512 DigitalSignatureAlgorithm = 0x10
)

var digitalSignatureAlgorithmNames = map[DigitalSignatureAlgorithm]string{
	SigSHA1WithRSA: "SHA_1WithRSAEncryption", SigSHA256WithRSA: "SHA_256WithRSAEncryption",
	SigSHA384WithRSA: "SHA_384WithRSAEncryption", SigSHA512WithRSA: "SHA_512WithRSAEncryption", SigRSASSAPSS: "RSASSA_PSS",
	SigECDSAWithSHA1: "ECDSAWithSHA_1", SigECDSAWithSHA256: "ECDSAWithSHA256", SigECDSAWithSHA384: "ECDSAWithSHA384",
	SigECDSAWithSHA512: "ECDSAWithSHA512",
}

func (v DigitalSignatureAlgorithm) String() string { return name(digitalSignatureAlgorithmNames, v) }

func (v DigitalSignatureAlgorithm) MarshalText() ([]byte, error) {
	return marshalName(digitalSignatureAlgorithmNames, v, "digital signature algorithm")
}

func (v *DigitalSignatureAlgorithm) UnmarshalText(b []byte) error {
	return unmarshalName(digitalSignatureAlgorithmNames, b, "digital signature algorithm", v)
}

// CryptographicParameters is the KMIP Cryptographic Parameters structure (§2.1.11, attribute §4.13), with the fields the
// KMS reads. Other holds the names of the fields a request set that the KMS does not read: the KMIP decoder fills it,
// and the crypto policy refuses a request that has any.
type CryptographicParameters struct {
	BlockCipherMode           *BlockCipherMode           `ttlv:"BlockCipherMode"`
	PaddingMethod             *PaddingMethod             `ttlv:"PaddingMethod"`
	HashingAlgorithm          *HashingAlgorithm          `ttlv:"HashingAlgorithm"`
	DigitalSignatureAlgorithm *DigitalSignatureAlgorithm `ttlv:"DigitalSignatureAlgorithm"`
	CryptographicAlgorithm    *CryptographicAlgorithm    `ttlv:"CryptographicAlgorithm"`
	RandomIV                  *bool                      `ttlv:"RandomIV"`
	IVLength                  *int32                     `ttlv:"IVLength"`
	TagLength                 *int32                     `ttlv:"TagLength"`
	Other                     []string
}

// cryptographicParametersJSON is the JSON form: KMIP field names, enumerations by KMIP name.
type cryptographicParametersJSON struct {
	BlockCipherMode           *BlockCipherMode           `json:"BlockCipherMode,omitempty"`
	PaddingMethod             *PaddingMethod             `json:"PaddingMethod,omitempty"`
	HashingAlgorithm          *HashingAlgorithm          `json:"HashingAlgorithm,omitempty"`
	DigitalSignatureAlgorithm *DigitalSignatureAlgorithm `json:"DigitalSignatureAlgorithm,omitempty"`
	CryptographicAlgorithm    *string                    `json:"CryptographicAlgorithm,omitempty"`
	RandomIV                  *bool                      `json:"RandomIV,omitempty"`
	IVLength                  *int32                     `json:"IVLength,omitempty"`
	TagLength                 *int32                     `json:"TagLength,omitempty"`
}

func (p CryptographicParameters) MarshalJSON() ([]byte, error) {
	out := cryptographicParametersJSON{
		BlockCipherMode: p.BlockCipherMode, PaddingMethod: p.PaddingMethod, HashingAlgorithm: p.HashingAlgorithm,
		DigitalSignatureAlgorithm: p.DigitalSignatureAlgorithm, RandomIV: p.RandomIV, IVLength: p.IVLength,
		TagLength: p.TagLength,
	}
	if p.CryptographicAlgorithm != nil {
		n, ok := algorithmNames[*p.CryptographicAlgorithm]
		if !ok {
			return nil, fmt.Errorf("unknown KMIP cryptographic algorithm 0x%08x", uint32(*p.CryptographicAlgorithm))
		}
		out.CryptographicAlgorithm = &n
	}
	return json.Marshal(out)
}

func (p *CryptographicParameters) UnmarshalJSON(b []byte) error {
	var in cryptographicParametersJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return err
	}
	*p = CryptographicParameters{
		BlockCipherMode: in.BlockCipherMode, PaddingMethod: in.PaddingMethod, HashingAlgorithm: in.HashingAlgorithm,
		DigitalSignatureAlgorithm: in.DigitalSignatureAlgorithm, RandomIV: in.RandomIV, IVLength: in.IVLength,
		TagLength: in.TagLength,
	}
	if in.CryptographicAlgorithm != nil {
		alg, err := ParseCryptographicAlgorithm(*in.CryptographicAlgorithm)
		if err != nil {
			return err
		}
		p.CryptographicAlgorithm = &alg
	}
	return nil
}
