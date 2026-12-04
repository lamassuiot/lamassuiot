package dispatch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var fixedNow = time.Date(2026, 11, 30, 10, 0, 0, 500_000_000, time.FixedZone("CET", 3600))

func node(tag ttlv.Tag, typ ttlv.Type, v any) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: typ, Value: v}
}

func structure(tag ttlv.Tag, children ...*ttlv.Node) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: ttlv.TypeStructure, Children: children}
}

func version(major, minor int32) *ttlv.Node {
	return structure(ttlv.TagProtocolVersion,
		node(ttlv.TagProtocolVersionMajor, ttlv.TypeInteger, major),
		node(ttlv.TagProtocolVersionMinor, ttlv.TypeInteger, minor))
}

func item(op kmip.Operation, id []byte, payload ...*ttlv.Node) *ttlv.Node {
	n := structure(ttlv.TagBatchItem, node(ttlv.TagOperation, ttlv.TypeEnumeration, uint32(op)))
	if id != nil {
		n.Children = append(n.Children, node(ttlv.TagUniqueBatchItemID, ttlv.TypeByteString, id))
	}
	n.Children = append(n.Children, structure(ttlv.TagRequestPayload, payload...))
	return n
}

func request(major, minor int32, items ...*ttlv.Node) *ttlv.Node {
	header := structure(ttlv.TagRequestHeader, version(major, minor),
		node(ttlv.TagClientCorrelationValue, ttlv.TypeTextString, "corr"),
		node(ttlv.TagBatchCount, ttlv.TypeInteger, int32(len(items))))
	return structure(ttlv.TagRequestMessage, append([]*ttlv.Node{header}, items...)...)
}

func tags(n *ttlv.Node) []ttlv.Tag {
	var out []ttlv.Tag
	for _, c := range n.Children {
		out = append(out, c.Tag)
	}
	return out
}

func enumValue(n *ttlv.Node, tag ttlv.Tag) uint32 {
	c := n.Child(tag)
	if c == nil {
		return 0xffffffff
	}
	return c.Value.(uint32)
}

func items(resp *ttlv.Node) []*ttlv.Node { return resp.All(ttlv.TagBatchItem) }

// newDispatcher allows every item unless opts set another authorizer.
func newDispatcher(opts ...Option) *Dispatcher {
	return New(append([]Option{WithClock(func() time.Time { return fixedNow }), WithAuthorizer(AllowAll)}, opts...)...)
}

// assertHeader checks the response header: its child order, the version, the time stamp and the batch count.
func assertHeader(t *testing.T, resp *ttlv.Node, major, minor int32, count int32) {
	t.Helper()
	require.Equal(t, ttlv.TagResponseMessage, resp.Tag)
	h := resp.Child(ttlv.TagResponseHeader)
	require.NotNil(t, h)
	assert.Equal(t, []ttlv.Tag{ttlv.TagProtocolVersion, ttlv.TagTimeStamp, ttlv.TagBatchCount}, tags(h))
	assert.True(t, ttlv.Equal(version(major, minor), h.Child(ttlv.TagProtocolVersion)), "protocol version")
	assert.Equal(t, time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC), h.Child(ttlv.TagTimeStamp).Value)
	assert.Equal(t, count, h.Child(ttlv.TagBatchCount).Value)
	assert.Len(t, items(resp), int(count))
}

func assertFailed(t *testing.T, it *ttlv.Node, reason kmip.ResultReason) {
	t.Helper()
	assert.EqualValues(t, kmip.StatusOperationFailed, enumValue(it, ttlv.TagResultStatus))
	assert.EqualValues(t, reason, enumValue(it, ttlv.TagResultReason))
	assert.NotNil(t, it.Child(ttlv.TagResultMessage))
	assert.Nil(t, it.Child(ttlv.TagResponsePayload))
}

func TestDispatcherSkeleton(t *testing.T) {
	ctx := context.Background()
	id := []byte{0xAB}

	t.Run("unregistered operation", func(t *testing.T) {
		resp := newDispatcher().Handle(ctx, request(2, 1, item(kmip.OpCreate, id)))
		assertHeader(t, resp, 2, 1, 1)
		it := items(resp)[0]
		assert.Equal(t, []ttlv.Tag{ttlv.TagOperation, ttlv.TagUniqueBatchItemID, ttlv.TagResultStatus, ttlv.TagResultReason, ttlv.TagResultMessage}, tags(it))
		assert.EqualValues(t, kmip.OpCreate, enumValue(it, ttlv.TagOperation))
		assert.Equal(t, id, it.Child(ttlv.TagUniqueBatchItemID).Value)
		assertFailed(t, it, kmip.ReasonOperationNotSupported)
	})

	t.Run("registered handler", func(t *testing.T) {
		d := newDispatcher()
		var got Item
		payload := structure(ttlv.TagResponsePayload, node(ttlv.TagUniqueIdentifier, ttlv.TypeTextString, "k1"))
		d.Register(kmip.OpCreate, func(_ context.Context, it Item) (*ttlv.Node, error) {
			got = it
			return payload, nil
		})
		arg := node(ttlv.TagObjectType, ttlv.TypeEnumeration, uint32(kmip.SymmetricKey))
		resp := d.Handle(ctx, request(2, 1, item(kmip.OpCreate, id, arg)))
		assertHeader(t, resp, 2, 1, 1)
		it := items(resp)[0]
		assert.Equal(t, []ttlv.Tag{ttlv.TagOperation, ttlv.TagUniqueBatchItemID, ttlv.TagResultStatus, ttlv.TagResponsePayload}, tags(it))
		assert.EqualValues(t, kmip.StatusSuccess, enumValue(it, ttlv.TagResultStatus))
		assert.Same(t, payload, it.Child(ttlv.TagResponsePayload))

		assert.Equal(t, kmip.OpCreate, got.Operation)
		assert.Equal(t, id, got.UniqueBatchItem)
		assert.Equal(t, Version{2, 1}, got.Header.ProtocolVersion)
		require.NotNil(t, got.Header.Node)
		assert.Same(t, arg, got.Payload.Child(ttlv.TagObjectType))
	})

	t.Run("handler without payload", func(t *testing.T) {
		d := newDispatcher()
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) { return nil, nil })
		it := items(d.Handle(ctx, request(2, 1, item(kmip.OpDestroy, nil))))[0]
		assert.Equal(t, []ttlv.Tag{ttlv.TagOperation, ttlv.TagResultStatus}, tags(it))
	})

	t.Run("handler result error", func(t *testing.T) {
		d := newDispatcher()
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) {
			return nil, &kmip.ResultError{Reason: kmip.ReasonPermissionDenied, Message: "not yours"}
		})
		it := items(d.Handle(ctx, request(2, 1, item(kmip.OpDestroy, nil))))[0]
		assertFailed(t, it, kmip.ReasonPermissionDenied)
		assert.Equal(t, "not yours", it.Child(ttlv.TagResultMessage).Value)
	})

	t.Run("handler internal error is not leaked", func(t *testing.T) {
		d := newDispatcher()
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) {
			return nil, errors.New("pq: password authentication failed for user kms")
		})
		it := items(d.Handle(ctx, request(2, 1, item(kmip.OpDestroy, nil))))[0]
		assertFailed(t, it, kmip.ReasonGeneralFailure)
		assert.Equal(t, "internal error", it.Child(ttlv.TagResultMessage).Value)
	})

	t.Run("authorizer denies", func(t *testing.T) {
		called := false
		var seen Item
		d := newDispatcher(WithAuthorizer(func(_ context.Context, it Item) error {
			seen = it
			return errors.New("denied")
		}))
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) { called = true; return nil, nil })
		it := items(d.Handle(ctx, request(2, 1, item(kmip.OpDestroy, id))))[0]
		assertFailed(t, it, kmip.ReasonPermissionDenied)
		assert.False(t, called, "handler must not run")
		assert.Equal(t, kmip.OpDestroy, seen.Operation)
		assert.Equal(t, id, seen.UniqueBatchItem)
	})

	t.Run("authorizer result error keeps its reason", func(t *testing.T) {
		d := newDispatcher(WithAuthorizer(func(context.Context, Item) error {
			return &kmip.ResultError{Reason: kmip.ReasonInvalidMessage, Message: "bad"}
		}))
		it := items(d.Handle(ctx, request(2, 1, item(kmip.OpDestroy, nil))))[0]
		assertFailed(t, it, kmip.ReasonInvalidMessage)
	})

	t.Run("no authorizer denies", func(t *testing.T) {
		called := false
		d := New(WithClock(func() time.Time { return fixedNow }))
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) { called = true; return nil, nil })
		it := items(d.Handle(ctx, request(2, 1, item(kmip.OpDestroy, nil))))[0]
		assertFailed(t, it, kmip.ReasonPermissionDenied)
		assert.False(t, called, "fail closed: without an authorizer no handler runs")
	})

	t.Run("authorizer allows", func(t *testing.T) {
		d := newDispatcher(WithAuthorizer(func(context.Context, Item) error { return nil }))
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) { return nil, nil })
		it := items(d.Handle(ctx, request(2, 1, item(kmip.OpDestroy, nil))))[0]
		assert.EqualValues(t, kmip.StatusSuccess, enumValue(it, ttlv.TagResultStatus))
	})

	t.Run("version 2.0 echoed", func(t *testing.T) {
		resp := newDispatcher().Handle(ctx, request(2, 0, item(kmip.OpCreate, nil)))
		assertHeader(t, resp, 2, 0, 1)
	})

	t.Run("unsupported version", func(t *testing.T) {
		d := newDispatcher()
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) { return nil, nil })
		resp := d.Handle(ctx, request(1, 4, item(kmip.OpDestroy, nil), item(kmip.OpCreate, nil)))
		assertHeader(t, resp, 2, 1, 2)
		for _, it := range items(resp) {
			assertFailed(t, it, kmip.ReasonUnsupportedProtocolVersion)
		}
	})

	t.Run("several items in order", func(t *testing.T) {
		d := newDispatcher()
		d.Register(kmip.OpDestroy, func(context.Context, Item) (*ttlv.Node, error) { return nil, nil })
		resp := d.Handle(ctx, request(2, 1, item(kmip.OpCreate, []byte{1}), item(kmip.OpDestroy, []byte{2})))
		assertHeader(t, resp, 2, 1, 2)
		its := items(resp)
		assertFailed(t, its[0], kmip.ReasonOperationNotSupported)
		assert.EqualValues(t, kmip.StatusSuccess, enumValue(its[1], ttlv.TagResultStatus))
		assert.Equal(t, []byte{2}, its[1].Child(ttlv.TagUniqueBatchItemID).Value)
	})

	t.Run("item without operation", func(t *testing.T) {
		bad := structure(ttlv.TagBatchItem, structure(ttlv.TagRequestPayload))
		resp := newDispatcher().Handle(ctx, request(2, 1, bad, item(kmip.OpCreate, nil)))
		assertHeader(t, resp, 2, 1, 2)
		first := items(resp)[0]
		assert.Nil(t, first.Child(ttlv.TagOperation))
		assertFailed(t, first, kmip.ReasonInvalidMessage)
		assertFailed(t, items(resp)[1], kmip.ReasonOperationNotSupported)
	})

	malformed := map[string]*ttlv.Node{
		"nil request":          nil,
		"not a request":        structure(ttlv.TagResponseMessage),
		"leaf root":            node(ttlv.TagRequestMessage, ttlv.TypeInteger, int32(1)),
		"no header":            structure(ttlv.TagRequestMessage, item(kmip.OpCreate, nil)),
		"no protocol version":  structure(ttlv.TagRequestMessage, structure(ttlv.TagRequestHeader, node(ttlv.TagBatchCount, ttlv.TypeInteger, int32(1))), item(kmip.OpCreate, nil)),
		"bad protocol version": structure(ttlv.TagRequestMessage, structure(ttlv.TagRequestHeader, structure(ttlv.TagProtocolVersion), node(ttlv.TagBatchCount, ttlv.TypeInteger, int32(1))), item(kmip.OpCreate, nil)),
		"batch count mismatch": func() *ttlv.Node {
			r := request(2, 1, item(kmip.OpCreate, nil))
			r.Children = append(r.Children, item(kmip.OpCreate, nil))
			return r
		}(),
		"no items":           request(2, 1),
		"symbolic operation": request(2, 1, structure(ttlv.TagBatchItem, &ttlv.Node{Tag: ttlv.TagOperation, Type: ttlv.TypeEnumeration, Symbol: "$X"})),
	}
	for name, req := range malformed {
		t.Run("malformed: "+name, func(t *testing.T) {
			var resp *ttlv.Node
			require.NotPanics(t, func() { resp = newDispatcher().Handle(ctx, req) })
			if name == "symbolic operation" { // a well-formed message with one bad item
				assertFailed(t, items(resp)[0], kmip.ReasonInvalidMessage)
				return
			}
			assertHeader(t, resp, 2, 1, 1)
			it := items(resp)[0]
			assert.Equal(t, []ttlv.Tag{ttlv.TagResultStatus, ttlv.TagResultReason, ttlv.TagResultMessage}, tags(it))
			assertFailed(t, it, kmip.ReasonInvalidMessage)
		})
	}

	t.Run("registry", func(t *testing.T) {
		d := newDispatcher()
		noop := func(context.Context, Item) (*ttlv.Node, error) { return nil, nil }
		d.Register(kmip.OpSign, noop)
		d.Register(kmip.OpCreate, noop)
		assert.Equal(t, []kmip.Operation{kmip.OpCreate, kmip.OpSign}, d.Operations())
		assert.Panics(t, func() { d.Register(kmip.OpSign, noop) })
		assert.Empty(t, New().Operations())
	})
}

// A failed item may carry a payload when its handler returns one with a *kmip.ResultError: Check answers the denied
// values that way (§6.1.7). Other errors keep dropping it.
func TestFailedItemKeepsPayload(t *testing.T) {
	d := newDispatcher()
	denied := structure(ttlv.TagResponsePayload, node(ttlv.TagCryptographicUsageMask, ttlv.TypeInteger, uint32(kmip.UsageSign)))
	d.Register(kmip.OpCheck, func(context.Context, Item) (*ttlv.Node, error) {
		return denied, &kmip.ResultError{Reason: kmip.ReasonIncompatibleCryptographicUsageMask, Message: "no"}
	})
	d.Register(kmip.OpActivate, func(context.Context, Item) (*ttlv.Node, error) {
		return denied, errors.New("internal")
	})

	resp := d.Handle(context.Background(), request(2, 1, item(kmip.OpCheck, nil)))
	it := items(resp)[0]
	assert.EqualValues(t, kmip.ReasonIncompatibleCryptographicUsageMask, enumValue(it, ttlv.TagResultReason))
	assert.Equal(t, []ttlv.Tag{ttlv.TagOperation, ttlv.TagResultStatus, ttlv.TagResultReason, ttlv.TagResultMessage, ttlv.TagResponsePayload}, tags(it))
	assert.True(t, ttlv.Equal(denied, it.Child(ttlv.TagResponsePayload)))

	resp = d.Handle(context.Background(), request(2, 1, item(kmip.OpActivate, nil)))
	assertFailed(t, items(resp)[0], kmip.ReasonGeneralFailure)
}

// A typed-nil *kmip.ResultError is a non-nil error with no reason in it: the dispatcher answers it as any other error
// instead of panicking — General Failure from a handler, Permission Denied from the authorizer (fail closed).
func TestTypedNilResultError(t *testing.T) {
	typedNil := func() error {
		var re *kmip.ResultError
		return re
	}

	d := newDispatcher()
	d.Register(kmip.OpActivate, func(context.Context, Item) (*ttlv.Node, error) { return nil, typedNil() })
	var resp *ttlv.Node
	require.NotPanics(t, func() { resp = d.Handle(context.Background(), request(2, 1, item(kmip.OpActivate, nil))) })
	assertFailed(t, items(resp)[0], kmip.ReasonGeneralFailure)

	d = newDispatcher(WithAuthorizer(func(context.Context, Item) error { return typedNil() }))
	d.Register(kmip.OpActivate, func(context.Context, Item) (*ttlv.Node, error) { return nil, nil })
	require.NotPanics(t, func() { resp = d.Handle(context.Background(), request(2, 1, item(kmip.OpActivate, nil))) })
	assertFailed(t, items(resp)[0], kmip.ReasonPermissionDenied)
}
