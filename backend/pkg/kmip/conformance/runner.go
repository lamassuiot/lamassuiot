package conformance

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Outcome of running one vector.
type Outcome string

const (
	OutcomePass    Outcome = "pass"
	OutcomeFail    Outcome = "fail"
	OutcomeNotSent Outcome = "not-sent" // every request was an Interop marker
)

// Result of running one vector against a target.
type Result struct {
	ID          string
	Outcome     Outcome
	PairsPassed int
	PairsTotal  int
	Diff        *Diff  // first difference, when the outcome is fail because of a response
	Err         string // when the vector could not be run to the end (transport, decoding, symbols)
}

// windowSlack widens the window of server-generated dates on both sides.
const windowSlack = 5 * time.Second

// Run replays a vector against target (CT design, "Runner"): requests have their symbols substituted, responses are
// compared with the expected ones, and the first mismatch stops the vector because later pairs depend on state.
func Run(ctx context.Context, v Vector, lenient []Lenient, target Target, now func() time.Time) Result {
	r := Result{ID: v.ID, Outcome: OutcomeFail}
	msgs, err := v.Messages()
	if err != nil {
		r.Err = err.Error()
		return r
	}
	pairs, err := Pairs(msgs)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	r.PairsTotal = len(pairs)
	if len(pairs) == 0 {
		r.Outcome = OutcomeNotSent
		return r
	}

	t0 := now().UTC().Truncate(time.Second)
	bindings := Bindings{}
	for i, p := range pairs {
		req, err := substitute(p.Request, bindings, t0)
		if err != nil {
			r.Err = fmt.Sprintf("pair %d: %v", i, err)
			return r
		}
		resp, err := target.Send(ctx, req)
		if err != nil {
			r.Err = fmt.Sprintf("pair %d: send: %v", i, err)
			return r
		}
		c := CompareContext{Pair: i, Bindings: bindings, Lenient: lenient,
			Window: Window{From: t0.Add(-windowSlack), To: now().Add(windowSlack)}}
		if d := Compare(c, p.Response, resp); d != nil {
			r.Diff = d
			return r
		}
		r.PairsPassed++
	}
	r.Outcome = OutcomePass
	return r
}

// substitute returns a copy of the request template with every symbol replaced: bound symbols take their value,
// "$NOW±n" becomes t0+n (and is bound, so a response echoing it must be equal), and an unbound symbol gets a generated
// value of its type, then bound.
func substitute(template *ttlv.Node, b Bindings, t0 time.Time) (*ttlv.Node, error) {
	n := cloneNode(template)
	var walk func(*ttlv.Node) error
	walk = func(n *ttlv.Node) error {
		if n.Symbol != "" {
			sym := n.Symbol
			n.Symbol = ""
			if offset, ok := nowOffset(sym); ok {
				at := t0.Add(offset)
				switch n.Type {
				case ttlv.TypeDateTime:
					n.Value = at
				case ttlv.TypeDateTimeExtended:
					n.Value = at.UnixMicro()
				default:
					return fmt.Errorf("%s on a %s", sym, n.Type)
				}
				b[sym] = n
			} else if bound, ok := b[sym]; ok {
				if bound.Type != n.Type {
					return fmt.Errorf("%s is bound to a %s, used as a %s", sym, bound.Type, n.Type)
				}
				n.Value = bound.Value
			} else {
				v, err := generate(n.Type)
				if err != nil {
					return fmt.Errorf("%s: %w", sym, err)
				}
				n.Value = v
				b[sym] = n
			}
		}
		for _, c := range n.Children {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	return n, walk(n)
}

// generate makes a fresh value for a symbol that first appears in a request.
func generate(t ttlv.Type) (any, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	switch t {
	case ttlv.TypeByteString:
		return b, nil
	case ttlv.TypeTextString:
		b[6] = b[6]&0x0f | 0x40 // UUID v4
		b[8] = b[8]&0x3f | 0x80
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
	}
	return nil, fmt.Errorf("cannot generate a %s value", t)
}

func cloneNode(n *ttlv.Node) *ttlv.Node {
	c := *n
	if n.Children != nil {
		c.Children = make([]*ttlv.Node, len(n.Children))
		for i, ch := range n.Children {
			c.Children[i] = cloneNode(ch)
		}
	}
	return &c
}
