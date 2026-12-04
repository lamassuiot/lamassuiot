package conformance

import (
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Capabilities is what a target declares it supports. The in-process target takes its operations from the dispatcher
// registry; the object types and algorithms come from the engine it runs on.
type Capabilities struct {
	Operations        []kmip.Operation
	ObjectTypes       []kmip.ObjectType
	Algorithms        []kmip.CryptographicAlgorithm
	BlockCipherModes  []uint32
	KeyFormatTypes    []uint32
	PaddingMethods    []uint32
	HashingAlgorithms []uint32
	Features          []string
}

// covered lists the need codes the capabilities cover.
func (c Capabilities) covered() NeedSet {
	set := NeedSet{}
	for _, v := range c.Operations {
		set.add("op:" + enumName(ttlv.TagOperation, uint32(v)))
	}
	for _, v := range c.ObjectTypes {
		set.add("obj:" + enumName(ttlv.TagObjectType, uint32(v)))
	}
	for _, v := range c.Algorithms {
		set.add("alg:" + enumName(ttlv.TagCryptographicAlgorithm, uint32(v)))
	}
	for kind, values := range map[string][]uint32{"mode": c.BlockCipherModes, "fmt": c.KeyFormatTypes, "pad": c.PaddingMethods, "hash": c.HashingAlgorithms} {
		tag := map[string]ttlv.Tag{"mode": ttlv.TagBlockCipherMode, "fmt": ttlv.TagKeyFormatType, "pad": ttlv.TagPaddingMethod, "hash": ttlv.TagHashingAlgorithm}[kind]
		for _, v := range values {
			set.add(kind + ":" + enumName(tag, v))
		}
	}
	for _, f := range c.Features {
		set.add("feature:" + f)
	}
	return set
}

// Missing lists, sorted, the needs the capabilities do not cover. policy:* and transport:* are never covered: they
// are decisions, not capabilities.
func (c Capabilities) Missing(n NeedSet) []string {
	covered := c.covered()
	var out []string
	for _, code := range n.Sorted() {
		if strings.HasPrefix(code, "policy:") || strings.HasPrefix(code, "transport:") || !covered.Has(code) {
			out = append(out, code)
		}
	}
	return out
}
