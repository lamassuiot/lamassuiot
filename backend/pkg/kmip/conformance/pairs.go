package conformance

import (
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Pair is one request and the response a vector expects for it.
type Pair struct {
	Request, Response *ttlv.Node
}

// Pairs groups a vector's messages into request/response pairs and drops the requests made only of Interop items
// (test markers the runner consumes), with their responses. No request of the 2.1 corpus mixes Interop with other
// operations; one that does is an error.
func Pairs(msgs []*ttlv.Node) ([]Pair, error) {
	if len(msgs)%2 != 0 {
		return nil, fmt.Errorf("%d messages: a request has no response", len(msgs))
	}
	var pairs []Pair
	for i := 0; i < len(msgs); i += 2 {
		req, resp := msgs[i], msgs[i+1]
		if req.Tag != ttlv.TagRequestMessage || resp.Tag != ttlv.TagResponseMessage {
			return nil, fmt.Errorf("message %d: want a RequestMessage then a ResponseMessage, got %s then %s", i, req.Tag, resp.Tag)
		}
		interop, other := 0, 0
		for _, bi := range req.All(ttlv.TagBatchItem) {
			if opName(bi) == "Interop" {
				interop++
			} else {
				other++
			}
		}
		switch {
		case interop > 0 && other > 0:
			return nil, fmt.Errorf("message %d mixes Interop with other operations", i)
		case interop > 0:
			continue
		}
		pairs = append(pairs, Pair{Request: req, Response: resp})
	}
	return pairs, nil
}

// opName returns the normalized Operation name of a batch item, or "" when it has none.
func opName(batchItem *ttlv.Node) string {
	n := batchItem.Child(ttlv.TagOperation)
	if n == nil {
		return ""
	}
	v, ok := n.Value.(uint32)
	if !ok {
		return ""
	}
	return enumName(ttlv.TagOperation, v)
}

// enumName returns the normalized name of an enumeration value, or its hex form when the tables do not name it.
func enumName(tag ttlv.Tag, v uint32) string {
	if name, ok := ttlv.EnumName(tag, v); ok {
		return name
	}
	return fmt.Sprintf("0x%08x", v)
}
