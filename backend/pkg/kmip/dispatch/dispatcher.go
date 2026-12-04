// Package dispatch turns a KMIP RequestMessage into a ResponseMessage: it reads the header and the batch items,
// authorizes each item and runs the handler registered for its operation.
//
// CT ships the skeleton only: an empty registry, the protocol versions 2.1 and 2.0 echoed, and the result reasons
// of a malformed message. Batch options, ID Placeholder, Maximum Response Size and version negotiation arrive in
// C7; the dispatcher is wired into the KMS endpoint in C8.
package dispatch

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Version is a KMIP protocol version.
type Version struct{ Major, Minor int32 }

var (
	v21 = Version{2, 1}
	v20 = Version{2, 0}
)

// Header is what a handler sees of the request header.
type Header struct {
	ProtocolVersion Version
	Node            *ttlv.Node // the raw RequestHeader
}

// Item is one batch item of a request.
type Item struct {
	Operation       kmip.Operation
	UniqueBatchItem []byte
	Payload         *ttlv.Node // RequestPayload, nil when absent
	Header          Header
}

// Handler serves one batch item. A returned *kmip.ResultError is answered with its reason and message, and with the
// payload when the handler returns one too; any other error is answered General Failure without its text or payload.
type Handler func(ctx context.Context, item Item) (payload *ttlv.Node, err error)

// Authorizer decides whether the caller may run one batch item. A non-nil error is answered Permission Denied, or
// with its own reason when it is a *kmip.ResultError. C8 provides the one backed by pki.json; it runs right before
// the handler and, from C7, once the item's ID Placeholder is resolved.
type Authorizer func(ctx context.Context, item Item) error

// Option configures a Dispatcher.
type Option func(*Dispatcher)

// WithAuthorizer sets the per-item Authorizer. Without one every item is denied (Permission Denied): the
// dispatcher fails closed, so forgetting the option in an endpoint cannot bypass authorization.
func WithAuthorizer(a Authorizer) Option { return func(d *Dispatcher) { d.authorize = a } }

// AllowAll authorizes every item. It is for tests and the conformance harness, which run without identities; a
// production endpoint passes the pki.json authorizer (C8).
func AllowAll(context.Context, Item) error { return nil }

// WithClock sets the clock of the response TimeStamp.
func WithClock(now func() time.Time) Option { return func(d *Dispatcher) { d.now = now } }

// Dispatcher holds the operation registry.
type Dispatcher struct {
	handlers  map[kmip.Operation]Handler
	authorize Authorizer
	now       func() time.Time
}

// New returns a Dispatcher with an empty registry.
func New(opts ...Option) *Dispatcher {
	d := &Dispatcher{handlers: map[kmip.Operation]Handler{}, now: time.Now}
	for _, o := range opts {
		o(d)
	}
	return d
}

// Register sets the handler of op. Registering an operation twice is a programming error and panics.
func (d *Dispatcher) Register(op kmip.Operation, h Handler) {
	if _, dup := d.handlers[op]; dup {
		panic(fmt.Sprintf("dispatch: operation %s registered twice", op))
	}
	d.handlers[op] = h
}

// Operations lists the registered operations in ascending order.
func (d *Dispatcher) Operations() []kmip.Operation {
	ops := make([]kmip.Operation, 0, len(d.handlers))
	for op := range d.handlers {
		ops = append(ops, op)
	}
	slices.Sort(ops)
	return ops
}

type result struct {
	op      *kmip.Operation
	id      []byte
	status  kmip.ResultStatus
	reason  kmip.ResultReason
	message string
	payload *ttlv.Node
}

func failed(reason kmip.ResultReason, message string) result {
	return result{status: kmip.StatusOperationFailed, reason: reason, message: message}
}

// Handle answers a RequestMessage. It never fails: a malformed message is answered Invalid Message.
func (d *Dispatcher) Handle(ctx context.Context, req *ttlv.Node) *ttlv.Node {
	header, batch, err := parseRequest(req)
	if err != nil {
		return d.response(v21, []result{failed(kmip.ReasonInvalidMessage, err.Error())})
	}

	version := header.ProtocolVersion
	if version != v21 && version != v20 {
		results := make([]result, len(batch))
		for i := range batch {
			results[i] = failed(kmip.ReasonUnsupportedProtocolVersion,
				fmt.Sprintf("protocol version %d.%d is not supported", version.Major, version.Minor))
		}
		return d.response(v21, results)
	}

	results := make([]result, len(batch))
	for i, bi := range batch {
		results[i] = d.item(ctx, header, bi)
	}
	return d.response(version, results)
}

func (d *Dispatcher) item(ctx context.Context, header Header, bi *ttlv.Node) result {
	var id []byte
	if n := bi.Child(ttlv.TagUniqueBatchItemID); n != nil {
		id, _ = n.Value.([]byte)
	}
	opNode := bi.Child(ttlv.TagOperation)
	opValue, ok := enumOf(opNode)
	if !ok {
		r := failed(kmip.ReasonInvalidMessage, "batch item without an Operation")
		r.id = id
		return r
	}
	op := kmip.Operation(opValue)
	it := Item{Operation: op, UniqueBatchItem: id, Payload: bi.Child(ttlv.TagRequestPayload), Header: header}

	r := d.run(ctx, it)
	r.op, r.id = &op, id
	return r
}

func (d *Dispatcher) run(ctx context.Context, it Item) result {
	if d.authorize == nil {
		return failed(kmip.ReasonPermissionDenied, "permission denied")
	}
	if err := d.authorize(ctx, it); err != nil {
		var re *kmip.ResultError
		if errors.As(err, &re) && re != nil {
			return failed(re.Reason, re.Message)
		}
		return failed(kmip.ReasonPermissionDenied, "permission denied")
	}
	h, ok := d.handlers[it.Operation]
	if !ok {
		return failed(kmip.ReasonOperationNotSupported, fmt.Sprintf("operation %s is not supported", it.Operation))
	}
	payload, err := h(ctx, it)
	if err != nil {
		var re *kmip.ResultError
		if errors.As(err, &re) && re != nil { // a typed-nil *ResultError carries no reason: General Failure below
			r := failed(re.Reason, re.Message)
			r.payload = payload // Check answers the denied values with its failure (§6.1.7)
			return r
		}
		return failed(kmip.ReasonGeneralFailure, "internal error")
	}
	return result{status: kmip.StatusSuccess, payload: payload}
}

func parseRequest(req *ttlv.Node) (Header, []*ttlv.Node, error) {
	if req == nil || req.Tag != ttlv.TagRequestMessage || req.Type != ttlv.TypeStructure {
		return Header{}, nil, errors.New("not a RequestMessage")
	}
	h := req.Child(ttlv.TagRequestHeader)
	if h == nil || h.Type != ttlv.TypeStructure {
		return Header{}, nil, errors.New("missing RequestHeader")
	}
	pv := h.Child(ttlv.TagProtocolVersion)
	major, ok1 := intOf(pv.Child(ttlv.TagProtocolVersionMajor))
	minor, ok2 := intOf(pv.Child(ttlv.TagProtocolVersionMinor))
	if pv == nil || !ok1 || !ok2 {
		return Header{}, nil, errors.New("missing or malformed ProtocolVersion")
	}
	batch := req.All(ttlv.TagBatchItem)
	count, ok := intOf(h.Child(ttlv.TagBatchCount))
	if !ok || len(batch) == 0 || int(count) != len(batch) {
		return Header{}, nil, fmt.Errorf("BatchCount does not match the %d batch items", len(batch))
	}
	for _, bi := range batch {
		if bi.Type != ttlv.TypeStructure {
			return Header{}, nil, errors.New("BatchItem is not a Structure")
		}
	}
	return Header{ProtocolVersion: Version{major, minor}, Node: h}, batch, nil
}

func intOf(n *ttlv.Node) (int32, bool) {
	if n == nil || n.Type != ttlv.TypeInteger {
		return 0, false
	}
	v, ok := n.Value.(int32)
	return v, ok
}

func enumOf(n *ttlv.Node) (uint32, bool) {
	if n == nil || n.Type != ttlv.TypeEnumeration {
		return 0, false
	}
	v, ok := n.Value.(uint32)
	return v, ok
}

func newLeaf(tag ttlv.Tag, typ ttlv.Type, v any) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: typ, Value: v}
}

func newStructure(tag ttlv.Tag, children ...*ttlv.Node) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: ttlv.TypeStructure, Children: children}
}

// response builds a ResponseMessage in the element order of the Specification and the OASIS vectors.
func (d *Dispatcher) response(v Version, results []result) *ttlv.Node {
	header := newStructure(ttlv.TagResponseHeader,
		newStructure(ttlv.TagProtocolVersion,
			newLeaf(ttlv.TagProtocolVersionMajor, ttlv.TypeInteger, v.Major),
			newLeaf(ttlv.TagProtocolVersionMinor, ttlv.TypeInteger, v.Minor)),
		newLeaf(ttlv.TagTimeStamp, ttlv.TypeDateTime, d.now().UTC().Truncate(time.Second)),
		newLeaf(ttlv.TagBatchCount, ttlv.TypeInteger, int32(len(results))))

	msg := newStructure(ttlv.TagResponseMessage, header)
	for _, r := range results {
		bi := newStructure(ttlv.TagBatchItem)
		if r.op != nil {
			bi.Children = append(bi.Children, newLeaf(ttlv.TagOperation, ttlv.TypeEnumeration, uint32(*r.op)))
		}
		if r.id != nil {
			bi.Children = append(bi.Children, newLeaf(ttlv.TagUniqueBatchItemID, ttlv.TypeByteString, r.id))
		}
		bi.Children = append(bi.Children, newLeaf(ttlv.TagResultStatus, ttlv.TypeEnumeration, uint32(r.status)))
		if r.status == kmip.StatusOperationFailed {
			bi.Children = append(bi.Children,
				newLeaf(ttlv.TagResultReason, ttlv.TypeEnumeration, uint32(r.reason)),
				newLeaf(ttlv.TagResultMessage, ttlv.TypeTextString, r.message))
		}
		if r.payload != nil {
			bi.Children = append(bi.Children, r.payload)
		}
		msg.Children = append(msg.Children, bi)
	}
	return msg
}
