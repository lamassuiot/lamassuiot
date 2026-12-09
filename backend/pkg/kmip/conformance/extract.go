package conformance

import (
	"sort"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// NeedSet is what a vector needs from a server, as codes "<kind>:<Name>" with the normalized KMIP name:
// op, obj, alg, mode, fmt, pad, hash, feature, policy, transport.
type NeedSet map[string]struct{}

func (n NeedSet) add(code string) { n[code] = struct{}{} }

// Has reports whether code is a need.
func (n NeedSet) Has(code string) bool {
	_, ok := n[code]
	return ok
}

// Sorted lists the needs in order.
func (n NeedSet) Sorted() []string {
	out := make([]string, 0, len(n))
	for c := range n {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// enumNeeds maps the tags whose values are needs to their kind.
var enumNeeds = map[ttlv.Tag]string{
	ttlv.TagObjectType:             "obj",
	ttlv.TagCryptographicAlgorithm: "alg",
	ttlv.TagBlockCipherMode:        "mode",
	ttlv.TagKeyFormatType:          "fmt",
	ttlv.TagPaddingMethod:          "pad",
	ttlv.TagHashingAlgorithm:       "hash",
}

// Needs derives what the vector needs. Everything comes from the requests, because responses describe the reference
// server (a Query lists its object types), except asynchronous processing, which shows only in the responses.
func Needs(pairs []Pair) NeedSet {
	needs := NeedSet{}
	for _, p := range pairs {
		if h := p.Request.Child(ttlv.TagRequestHeader); h != nil && h.Child(ttlv.TagAuthentication) != nil {
			needs.add("feature:login")
		}
		for _, bi := range p.Request.All(ttlv.TagBatchItem) {
			op := opName(bi)
			if op != "" {
				needs.add("op:" + op)
			}
			switch op {
			case "Login", "Logout", "DelegatedLogin":
				needs.add("feature:login")
			case "Encrypt":
				if usesGCMClientIV(bi) {
					needs.add("policy:gcm-client-iv")
				}
			case "Sign", "SignatureVerify":
				if usesSHA1(bi) {
					needs.add("policy:sha1")
				}
			case "Create", "CreateKeyPair":
				walk(bi.Child(ttlv.TagRequestPayload), func(n *ttlv.Node) {
					if n.Tag == ttlv.TagVendorIdentification {
						needs.add("attr:vendor") // a vendor attribute set on create: attribute operations, C6
					}
				})
			}
		}
		walk(p.Request, func(n *ttlv.Node) {
			switch n.Tag {
			case ttlv.TagCorrelationValue, ttlv.TagInitIndicator, ttlv.TagFinalIndicator:
				needs.add("feature:streaming")
			case ttlv.TagAttestationCapableIndicator:
				needs.add("feature:attestation")
			case ttlv.TagQuantumSafe, ttlv.TagProtectionLevel, ttlv.TagProtectionPeriod:
				needs.add("attr:QuantumSafe") // a Quantum Safe evaluation of the requested key
			}
			if kind, ok := enumNeeds[n.Tag]; ok && n.Type == ttlv.TypeEnumeration {
				if v, ok := n.Value.(uint32); ok {
					needs.add(kind + ":" + enumName(n.Tag, v))
				}
			}
		})
		walk(p.Response, func(n *ttlv.Node) {
			if n.Tag == ttlv.TagAttributes && extractableKey(n) {
				needs.add("attr:Extractable") // the server is expected to make a private or symmetric key extractable
			}
			if n.Tag == ttlv.TagAsynchronousCorrelationValue {
				needs.add("feature:async")
			}
			if n.Tag == ttlv.TagResultStatus && n.Value == uint32(kmip.StatusOperationPending) {
				needs.add("feature:async")
			}
		})
	}
	return needs
}

// extractableKey reports whether an Attributes structure says Extractable=true for a private or symmetric key: a public
// key is extractable on any server.
func extractableKey(attrs *ttlv.Node) bool {
	e := attrs.Child(ttlv.TagExtractable)
	if e == nil || e.Value != true {
		return false
	}
	t := attrs.Child(ttlv.TagObjectType)
	return t != nil && (t.Value == uint32(kmip.PrivateKey) || t.Value == uint32(kmip.SymmetricKey))
}

func walk(n *ttlv.Node, f func(*ttlv.Node)) {
	if n == nil {
		return
	}
	f(n)
	for _, c := range n.Children {
		walk(c, f)
	}
}

// usesGCMClientIV: an Encrypt under GCM whose request carries the IV (decision 3 forbids it).
func usesGCMClientIV(batchItem *ttlv.Node) bool {
	payload := batchItem.Child(ttlv.TagRequestPayload)
	if payload.Child(ttlv.TagIVCounterNonce) == nil {
		return false
	}
	mode := payload.Child(ttlv.TagCryptographicParameters).Child(ttlv.TagBlockCipherMode)
	if mode == nil {
		return false
	}
	v, _ := mode.Value.(uint32)
	return enumName(ttlv.TagBlockCipherMode, v) == "GCM"
}

// usesSHA1: a signature with SHA-1 as its hash (decision 9 rejects it).
func usesSHA1(batchItem *ttlv.Node) bool {
	params := batchItem.Child(ttlv.TagRequestPayload).Child(ttlv.TagCryptographicParameters)
	if h := params.Child(ttlv.TagHashingAlgorithm); h != nil {
		if v, ok := h.Value.(uint32); ok && enumName(ttlv.TagHashingAlgorithm, v) == "SHA_1" {
			return true
		}
	}
	if d := params.Child(ttlv.TagDigitalSignatureAlgorithm); d != nil {
		if v, ok := d.Value.(uint32); ok && strings.Contains(enumName(ttlv.TagDigitalSignatureAlgorithm, v), "SHA1") {
			return true
		}
	}
	return false
}
