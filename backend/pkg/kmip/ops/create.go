package ops

import (
	"context"
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// Create (§6.1.8) and Create Key Pair (§6.1.9). Objects created over KMIP start Pre-Active unless the request gives an
// Activation Date that has passed (C4 D8). Nothing the client sends is silently dropped: an attribute the KMS does not
// keep is Invalid Attribute (D21).

type createRequest struct {
	ObjectType *kmip.ObjectType `ttlv:"ObjectType"`
	Attributes *ttlv.Node       `ttlv:"Attributes"`
}

type createResponse struct {
	ObjectType       kmip.ObjectType `ttlv:"ObjectType"`
	UniqueIdentifier string          `ttlv:"UniqueIdentifier"`
}

type createKeyPairRequest struct {
	Common  *ttlv.Node `ttlv:"CommonAttributes"`
	Private *ttlv.Node `ttlv:"PrivateKeyAttributes"`
	Public  *ttlv.Node `ttlv:"PublicKeyAttributes"`
}

type createKeyPairResponse struct {
	Private string `ttlv:"PrivateKeyUniqueIdentifier"`
	Public  string `ttlv:"PublicKeyUniqueIdentifier"`
}

// createAttributes are the attributes a client may give when it creates an object.
type createAttributes struct {
	algorithm  *kmip.CryptographicAlgorithm
	length     *int
	mask       *kmip.UsageMask
	name       *string
	activation *time.Time
	params     *kmip.CryptographicParameters
	limits     *kmip.UsageLimits
	groups     []string
	curve      bool // the length came from a Recommended Curve
}

// curveLengths maps the Recommended Curves the KMS offers to their length in bits.
var curveLengths = map[string]int{"P_224": 224, "P_256": 256, "P_384": 384, "P_521": 521}

func invalidAttribute(format string, args ...any) error {
	return &kmip.ResultError{Reason: kmip.ReasonInvalidAttribute, Message: fmt.Sprintf(format, args...)}
}

// parseAttributes reads the attributes of a creation (an Attributes, Common, Private or Public Key Attributes
// structure). n may be nil.
func parseAttributes(n *ttlv.Node) (createAttributes, error) {
	var a createAttributes
	if n == nil {
		return a, nil
	}
	seen := map[ttlv.Tag]bool{}
	for _, c := range n.Children {
		attr := c.Tag.String()
		if seen[c.Tag] && attr != "ObjectGroup" {
			return a, invalidAttribute("%s: the KMS keeps one instance", attr)
		}
		seen[c.Tag] = true
		wrong := invalidAttribute("%s: unexpected %s value", attr, c.Type)
		switch attr {
		case "CryptographicAlgorithm":
			v, ok := c.Value.(uint32)
			if !ok {
				return a, wrong
			}
			alg := kmip.CryptographicAlgorithm(v)
			a.algorithm = &alg
		case "CryptographicLength":
			v, ok := c.Value.(int32)
			if !ok || v <= 0 {
				return a, wrong
			}
			if a.curve {
				return a, invalidAttribute("give either a Cryptographic Length or a Recommended Curve")
			}
			l := int(v)
			a.length = &l
		case "CryptographicUsageMask":
			v, ok := c.Value.(uint32)
			if !ok {
				return a, wrong
			}
			m := kmip.UsageMask(v)
			a.mask = &m
		case "Name":
			var nv nameValue
			if err := ttlv.Unmarshal(c, &nv); err != nil {
				return a, wrong
			}
			a.name = &nv.Value
		case "ActivationDate":
			v, ok := c.Value.(time.Time)
			if !ok {
				return a, wrong
			}
			a.activation = &v
		case "CryptographicParameters":
			p, err := decodeParameters(c)
			if err != nil {
				return a, err
			}
			a.params = p
		case "UsageLimits":
			var ul usageLimitsValue
			if err := ttlv.Unmarshal(c, &ul); err != nil {
				return a, wrong
			}
			a.limits = &kmip.UsageLimits{Total: ul.Total, Count: ul.Count, Unit: ul.Unit}
		case "ObjectGroup":
			v, ok := c.Value.(string)
			if !ok {
				return a, wrong
			}
			a.groups = append(a.groups, v)
		case "CryptographicDomainParameters":
			curve := c.Child(ttlv.TagRecommendedCurve)
			if curve == nil || len(c.Children) != 1 {
				return a, invalidAttribute("%s: only a Recommended Curve is supported", attr)
			}
			v, _ := curve.Value.(uint32)
			curveName, _ := ttlv.EnumName(ttlv.TagRecommendedCurve, v)
			l, ok := curveLengths[curveName]
			if !ok {
				return a, invalidAttribute("%s: curve %s is not supported", attr, curveName)
			}
			if a.length != nil {
				return a, invalidAttribute("give either a Cryptographic Length or a Recommended Curve")
			}
			a.length, a.curve = &l, true
		default:
			return a, invalidAttribute("attribute %s cannot be set on create", attr)
		}
	}
	return a, nil
}

func (h handlers) create(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	var req createRequest
	if err := decode(item, &req); err != nil {
		return nil, err
	}
	if req.ObjectType == nil || *req.ObjectType != kmip.SymmetricKey {
		return nil, invalidField("Create makes symmetric keys only: use Create Key Pair for key pairs")
	}
	if req.Attributes == nil {
		return nil, invalidField("Attributes required")
	}
	a, err := parseAttributes(req.Attributes)
	if err != nil {
		return nil, err
	}
	if a.algorithm == nil || *a.algorithm != kmip.AES {
		return nil, invalidField("Create makes AES keys only")
	}
	if a.curve {
		return nil, invalidAttribute("CryptographicDomainParameters: an AES key has no curve")
	}
	if a.length == nil {
		return nil, invalidField("Cryptographic Length required")
	}
	in := services.CreateKeyInput{Algorithm: kmip.AES.String(), Size: *a.length, PreActive: true, ActivationDate: a.activation,
		UsageMask: a.mask, UsageLimits: a.limits, Parameters: a.params, Tags: a.groups}
	if a.name != nil {
		in.Name = *a.name
	}
	key, err := h.svc.CreateKey(ctx, in)
	if err != nil {
		return nil, resultError(err)
	}
	return respond(createResponse{ObjectType: kmip.SymmetricKey, UniqueIdentifier: key.ID})
}

func (h handlers) createKeyPair(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	var req createKeyPairRequest
	if err := decode(item, &req); err != nil {
		return nil, err
	}
	common, err := parseAttributes(req.Common)
	if err != nil {
		return nil, err
	}
	private, err := parseAttributes(req.Private)
	if err != nil {
		return nil, err
	}
	public, err := parseAttributes(req.Public)
	if err != nil {
		return nil, err
	}
	if common.params != nil || private.params != nil || public.params != nil {
		return nil, invalidAttribute("CryptographicParameters: only symmetric keys keep them")
	}
	if public.limits != nil {
		return nil, invalidAttribute("UsageLimits: only the private key consumes them")
	}

	alg := first(common.algorithm, private.algorithm, public.algorithm)
	length := first(common.length, private.length, public.length)
	if alg == nil || (*alg != kmip.RSA && *alg != kmip.ECDSA && *alg != kmip.EC) {
		return nil, invalidField("Create Key Pair makes RSA, ECDSA and EC keys")
	}
	if length == nil {
		return nil, invalidField("Cryptographic Length or Recommended Curve required")
	}
	in := services.CreateKeyInput{
		Algorithm:       alg.String(),
		Size:            *length,
		PreActive:       true,
		ActivationDate:  first(common.activation, private.activation, public.activation),
		UsageMask:       first(private.mask, common.mask),
		PublicUsageMask: first(public.mask, common.mask),
		UsageLimits:     first(private.limits, common.limits),
		Tags:            append(append(common.groups, private.groups...), public.groups...),
	}
	if n := first(private.name, common.name); n != nil {
		in.Name = *n
	}
	if public.name != nil {
		in.PublicName = *public.name
	}
	key, err := h.svc.CreateKey(ctx, in)
	if err != nil {
		return nil, resultError(err)
	}
	return respond(createKeyPairResponse{Private: key.ID, Public: key.PublicKeyID})
}

// first returns the first non-nil value.
func first[T any](values ...*T) *T {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}
