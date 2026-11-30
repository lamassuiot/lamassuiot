package conformance

import (
	"context"
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// oracle answers each request with the vector's expected response, its symbols filled consistently: values the
// requests carried are reused, the rest are generated once. It proves the runner and the comparator accept a
// correct server.
type oracle struct {
	pairs    []Pair
	next     int
	bindings Bindings
	mutate   func(pair int, resp *ttlv.Node)
}

func newOracle(pairs []Pair, mutate func(pair int, resp *ttlv.Node)) *oracle {
	return &oracle{pairs: pairs, bindings: Bindings{}, mutate: mutate}
}

func (o *oracle) Capabilities() Capabilities { return Capabilities{} }

func (o *oracle) Send(_ context.Context, req *ttlv.Node) (*ttlv.Node, error) {
	if o.next >= len(o.pairs) {
		return nil, fmt.Errorf("oracle: no more pairs")
	}
	p := o.pairs[o.next]
	if err := o.learn(p.Request, req); err != nil {
		return nil, err
	}
	resp := cloneNode(p.Response)
	if err := o.fill(resp); err != nil {
		return nil, err
	}
	if o.mutate != nil {
		o.mutate(o.next, resp)
	}
	o.next++
	return resp, nil
}

// learn binds the template request's symbols to the values the runner sent, walking both trees in parallel.
func (o *oracle) learn(template, actual *ttlv.Node) error {
	if template.Tag != actual.Tag || len(template.Children) != len(actual.Children) {
		return fmt.Errorf("oracle: request does not follow the vector at %s", template.Tag)
	}
	if template.Symbol != "" {
		o.bindings[template.Symbol] = actual
	}
	for i := range template.Children {
		if err := o.learn(template.Children[i], actual.Children[i]); err != nil {
			return err
		}
	}
	return nil
}

func (o *oracle) fill(n *ttlv.Node) error {
	if n.Symbol != "" {
		if bound, ok := o.bindings[n.Symbol]; ok {
			n.Value = bound.Value
		} else if offset, ok := nowOffset(n.Symbol); ok {
			now := time.Now().UTC().Truncate(time.Second).Add(offset)
			if n.Type == ttlv.TypeDateTimeExtended {
				n.Value = now.UnixMicro()
			} else {
				n.Value = now
			}
		} else {
			v, err := generate(n.Type)
			if err != nil {
				return fmt.Errorf("oracle: %s: %w", n.Symbol, err)
			}
			n.Value = v
			o.bindings[n.Symbol] = n
		}
		n.Symbol = ""
	}
	for _, c := range n.Children {
		if err := o.fill(c); err != nil {
			return err
		}
	}
	return nil
}
