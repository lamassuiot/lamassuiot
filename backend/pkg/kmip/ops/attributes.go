package ops

import (
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// attributeNode encodes one attribute instance as the TTLV item named after the attribute (§4, Profiles 2.1 §5.4.1).
func attributeNode(a kmip.Attribute) (*ttlv.Node, error) {
	tag, ok := ttlv.TagByName(a.Name)
	if !ok {
		return nil, fmt.Errorf("unknown attribute %s", a.Name)
	}
	leaf := func(t ttlv.Type, v any) (*ttlv.Node, error) { return &ttlv.Node{Tag: tag, Type: t, Value: v}, nil }
	enum := func(enumTag ttlv.Tag, name string) (uint32, error) {
		v, ok := ttlv.EnumByName(enumTag, name)
		if !ok {
			return 0, fmt.Errorf("attribute %s: unknown %s %q", a.Name, enumTag, name)
		}
		return v, nil
	}

	switch v := a.Value.(type) {
	case string:
		return leaf(ttlv.TypeTextString, v)
	case bool:
		return leaf(ttlv.TypeBoolean, v)
	case int32:
		return leaf(ttlv.TypeInteger, v)
	case time.Time:
		return leaf(ttlv.TypeDateTime, v.UTC().Truncate(time.Second))
	case kmip.UsageMask:
		return leaf(ttlv.TypeInteger, uint32(v))
	case kmip.State:
		return leaf(ttlv.TypeEnumeration, uint32(v))
	case kmip.ObjectType:
		return leaf(ttlv.TypeEnumeration, uint32(v))
	case kmip.CryptographicAlgorithm:
		return leaf(ttlv.TypeEnumeration, uint32(v))
	case kmip.Name:
		if a.Name == "AlternativeName" {
			t, err := enum(ttlv.TagAlternativeNameType, v.Type)
			if err != nil {
				return nil, err
			}
			return ttlv.Marshal(tag, alternativeNameValue{Value: v.Value, Type: t})
		}
		t, err := enum(ttlv.TagNameType, v.Type)
		if err != nil {
			return nil, err
		}
		return ttlv.Marshal(tag, nameValue{Value: v.Value, Type: t})
	case kmip.Link:
		t, err := enum(ttlv.TagLinkType, v.Type)
		if err != nil {
			return nil, err
		}
		return ttlv.Marshal(tag, linkValue{Type: t, LinkedID: v.LinkedObjectID})
	case kmip.RevocationReason:
		return ttlv.Marshal(tag, revocationReason{Code: v.Code, Message: v.Message})
	case kmip.UsageLimits:
		return ttlv.Marshal(tag, usageLimitsValue{Total: v.Total, Count: v.Count, Unit: v.Unit})
	case kmip.CryptographicParameters:
		return ttlv.Marshal(tag, v)
	}
	return nil, fmt.Errorf("attribute %s: unsupported value %T", a.Name, a.Value)
}
