package cms

import (
	"bytes"
	"encoding/asn1"
	"fmt"
)

// ContentInfo wraps a single CMS value (RFC 5652 §3). Content is its DER
// encoding without the explicit [0] tag. Unknown content types are preserved.
type ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

// ParseContentInfo reads one complete CMS wrapper without interpreting its payload.
func ParseContentInfo(der []byte) (*ContentInfo, error) {
	var ci contentInfo
	if err := decodeDER(der, &ci); err != nil {
		return nil, err
	}
	if err := checkContent(ci.Content.Bytes); err != nil {
		return nil, err
	}
	return &ContentInfo{ContentType: ci.ContentType, Content: ci.Content.Bytes}, nil
}

// MarshalDER adds the explicit [0] wrapper around Content.
func (ci ContentInfo) MarshalDER() ([]byte, error) {
	if err := checkContent(ci.Content); err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{
		ContentType: ci.ContentType,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: ci.Content},
	})
}

func checkContent(der []byte) error {
	var value asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &value); err != nil || len(rest) != 0 {
		return fmt.Errorf("cms: ContentInfo must contain exactly one DER value")
	}
	return nil
}

// NewData wraps arbitrary bytes as CMS id-data.
func NewData(data []byte) (*ContentInfo, error) {
	der, err := asn1.Marshal(data)
	if err != nil {
		return nil, err
	}
	return &ContentInfo{ContentType: OIDData(), Content: der}, nil
}

// Data extracts the octets from an id-data message.
func (ci ContentInfo) Data() ([]byte, error) {
	if !ci.ContentType.Equal(oidData) {
		return nil, fmt.Errorf("cms: expected data, got %s", ci.ContentType)
	}
	var data []byte
	if err := decodeDER(ci.Content, &data); err != nil {
		return nil, err
	}
	return data, nil
}

// SignedData parses an id-signedData message without verifying its signatures.
func (ci ContentInfo) SignedData() (*SignedData, error) {
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("cms: expected signedData, got %s", ci.ContentType)
	}
	return ParseSignedData(ci.Content)
}

// EnvelopedData parses an id-envelopedData message without decrypting it.
func (ci ContentInfo) EnvelopedData() (*EnvelopedData, error) {
	if !ci.ContentType.Equal(oidEnvelopedData) {
		return nil, fmt.Errorf("cms: expected envelopedData, got %s", ci.ContentType)
	}
	return ParseEnvelopedData(ci.Content)
}

// ParseSignedData decodes bare SignedData DER without verifying signatures.
func ParseSignedData(der []byte) (*SignedData, error) {
	var sd SignedData
	if err := decodeDER(der, &sd); err != nil {
		return nil, err
	}
	return &sd, nil
}

// MarshalDER encodes the SignedData without a ContentInfo wrapper.
func (sd SignedData) MarshalDER() ([]byte, error) { return asn1.Marshal(sd) }

// ParseEnvelopedData decodes bare EnvelopedData DER without decrypting it.
func ParseEnvelopedData(der []byte) (*EnvelopedData, error) {
	var env EnvelopedData
	if err := decodeDER(der, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

// MarshalDER encodes the EnvelopedData without a ContentInfo wrapper.
func (env EnvelopedData) MarshalDER() ([]byte, error) { return asn1.Marshal(env) }

// encoding/asn1 tolerates extra SEQUENCE fields and unsorted SETs. Require
// the same encoding before using the decoded fields to reconstruct signed bytes.
func decodeDER[T any](der []byte, dst *T) error {
	return decodeDERWithParams(der, dst, "")
}

func decodeDERWithParams[T any](der []byte, dst *T, params string) error {
	rest, err := asn1.UnmarshalWithParams(der, dst, params)
	if err != nil {
		return fmt.Errorf("cms: decode %T: %w", *dst, err)
	}
	if len(rest) != 0 {
		return fmt.Errorf("cms: trailing data after %T", *dst)
	}
	canonical, err := asn1.MarshalWithParams(*dst, params)
	if err != nil || !bytes.Equal(der, canonical) {
		return fmt.Errorf("cms: invalid DER for %T", *dst)
	}
	return nil
}
