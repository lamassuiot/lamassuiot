package ops

import (
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Request and response payloads of the C3 operations (Specification 2.1 §6.1), for ttlv.Unmarshal and ttlv.Marshal.

type idRequest struct {
	UniqueIdentifier *string `ttlv:"UniqueIdentifier"`
}

type idResponse struct {
	UniqueIdentifier string `ttlv:"UniqueIdentifier"`
}

type revocationReason struct {
	Code    kmip.RevocationReasonCode `ttlv:"RevocationReasonCode"`
	Message string                    `ttlv:"RevocationMessage,omitempty"`
}

type revokeRequest struct {
	UniqueIdentifier         *string           `ttlv:"UniqueIdentifier"`
	Reason                   *revocationReason `ttlv:"RevocationReason"`
	CompromiseOccurrenceDate *time.Time        `ttlv:"CompromiseOccurrenceDate"`
}

type checkRequest struct {
	UniqueIdentifier *string        `ttlv:"UniqueIdentifier"`
	UsageLimitsCount *int64         `ttlv:"UsageLimitsCount"`
	UsageMask        kmip.UsageMask `ttlv:"CryptographicUsageMask,omitempty"`
}

// checkResponse carries the identifier on success and only the denied values on denial (§6.1.7).
type checkResponse struct {
	UniqueIdentifier string         `ttlv:"UniqueIdentifier,omitempty"`
	UsageLimitsCount *int64         `ttlv:"UsageLimitsCount"`
	UsageMask        kmip.UsageMask `ttlv:"CryptographicUsageMask,omitempty"`
}

// getAttributesRequest keeps the references raw: a reference is a tag (Enumeration) or a vendor attribute (Structure).
type getAttributesRequest struct {
	UniqueIdentifier *string      `ttlv:"UniqueIdentifier"`
	References       []*ttlv.Node `ttlv:"AttributeReference"`
}

type getAttributesResponse struct {
	UniqueIdentifier string     `ttlv:"UniqueIdentifier"`
	Attributes       *ttlv.Node `ttlv:"Attributes"`
}

type getAttributeListResponse struct {
	UniqueIdentifier string   `ttlv:"UniqueIdentifier"`
	References       []uint32 `ttlv:"AttributeReference"`
}

// Structures of attribute values (§4).
type nameValue struct {
	Value string `ttlv:"NameValue"`
	Type  uint32 `ttlv:"NameType"`
}

type alternativeNameValue struct {
	Value string `ttlv:"AlternativeNameValue"`
	Type  uint32 `ttlv:"AlternativeNameType"`
}

type linkValue struct {
	Type     uint32 `ttlv:"LinkType"`
	LinkedID string `ttlv:"LinkedObjectIdentifier"`
}

type usageLimitsValue struct {
	Total int64                `ttlv:"UsageLimitsTotal"`
	Count int64                `ttlv:"UsageLimitsCount"`
	Unit  kmip.UsageLimitsUnit `ttlv:"UsageLimitsUnit"`
}
