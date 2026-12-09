package conformance

import (
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var t0 = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func s(tag ttlv.Tag, children ...*ttlv.Node) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: ttlv.TypeStructure, Children: children}
}
func text(tag ttlv.Tag, v string) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: ttlv.TypeTextString, Value: v}
}
func integer(tag ttlv.Tag, v int32) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: ttlv.TypeInteger, Value: v}
}
func date(tag ttlv.Tag, v time.Time) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: ttlv.TypeDateTime, Value: v}
}
func sym(tag ttlv.Tag, typ ttlv.Type, symbol string) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: typ, Symbol: symbol}
}

// resp wraps payload children in ResponseMessage/BatchItem/ResponsePayload.
func resp(children ...*ttlv.Node) *ttlv.Node {
	return s(ttlv.TagResponseMessage, s(ttlv.TagBatchItem, s(ttlv.TagResponsePayload, children...)))
}

func attrs(children ...*ttlv.Node) *ttlv.Node { return s(ttlv.TagAttributes, children...) }

func ctx(lenient ...Lenient) CompareContext {
	return CompareContext{Pair: 2, Bindings: Bindings{}, Lenient: lenient,
		Window: Window{From: t0.Add(-5 * time.Second), To: t0.Add(10 * time.Second)}}
}

const payload = "ResponseMessage[2]/BatchItem/ResponsePayload/"

func TestCompare(t *testing.T) {
	uid := func(v string) *ttlv.Node { return text(ttlv.TagUniqueIdentifier, v) }
	nameA := text(ttlv.TagAttributeName, "a")
	nameB := text(ttlv.TagAttributeName, "b")
	length := integer(ttlv.TagCryptographicLength, 256)

	cases := []struct {
		name     string
		c        CompareContext
		expected *ttlv.Node
		actual   *ttlv.Node
		wantPath string // "" means equal
	}{
		{"equal", ctx(), resp(uid("k"), length), resp(uid("k"), length), ""},
		{"value differs", ctx(), resp(uid("k")), resp(uid("x")), payload + "UniqueIdentifier"},
		{"type differs", ctx(), resp(uid("k")), resp(&ttlv.Node{Tag: ttlv.TagUniqueIdentifier, Type: ttlv.TypeByteString, Value: []byte("k")}), payload + "UniqueIdentifier"},
		{"missing element", ctx(), resp(uid("k"), length), resp(uid("k")), payload + "CryptographicLength"},
		{"extra element", ctx(), resp(uid("k")), resp(uid("k"), length), payload + "CryptographicLength"},
		{"order outside Attributes", ctx(), resp(uid("k"), length), resp(length, uid("k")), payload + "UniqueIdentifier"},
		{"Attributes reordered", ctx(), resp(attrs(nameA, length)), resp(attrs(length, nameA)), ""},
		{"Attributes multiset", ctx(), resp(attrs(nameA, nameA)), resp(attrs(nameA, nameB)), payload + "Attributes/AttributeName[1]"},
		{"indexed siblings", ctx(), resp(uid("a"), uid("b")), resp(uid("a"), uid("c")), payload + "UniqueIdentifier[1]"},

		{"ResultMessage by type", ctx(), s(ttlv.TagResponseMessage, s(ttlv.TagBatchItem, text(ttlv.TagResultMessage, "theirs"))),
			s(ttlv.TagResponseMessage, s(ttlv.TagBatchItem, text(ttlv.TagResultMessage, "ours"))), ""},
		{"ServerCorrelationValue optional", ctx(), s(ttlv.TagResponseMessage, s(ttlv.TagResponseHeader, text(ttlv.TagServerCorrelationValue, "55EB"), integer(ttlv.TagBatchCount, 1))),
			s(ttlv.TagResponseMessage, s(ttlv.TagResponseHeader, integer(ttlv.TagBatchCount, 1))), ""},
		{"ServerCorrelationValue by type", ctx(), s(ttlv.TagResponseMessage, s(ttlv.TagResponseHeader, text(ttlv.TagServerCorrelationValue, "55EB"))),
			s(ttlv.TagResponseMessage, s(ttlv.TagResponseHeader, text(ttlv.TagServerCorrelationValue, "other"))), ""},

		{"lenient type", ctx(Lenient{Path: "ResponseMessage[*]/BatchItem/ResponsePayload/UniqueIdentifier", Mode: LenientType, Why: "w"}),
			resp(uid("k")), resp(uid("x")), ""},
		{"lenient type keeps the type", ctx(Lenient{Path: "ResponseMessage/BatchItem/ResponsePayload/UniqueIdentifier", Mode: LenientType, Why: "w"}),
			resp(uid("k")), resp(integer(ttlv.TagUniqueIdentifier, 1)), payload + "UniqueIdentifier"},
		{"lenient optional missing", ctx(Lenient{Path: payload + "CryptographicLength", Mode: LenientOptional, Why: "w"}),
			resp(uid("k"), length), resp(uid("k")), ""},
		{"lenient optional present is compared", ctx(Lenient{Path: payload + "CryptographicLength", Mode: LenientOptional, Why: "w"}),
			resp(uid("k"), length), resp(uid("k"), integer(ttlv.TagCryptographicLength, 128)), payload + "CryptographicLength"},
		{"lenient ignore", ctx(Lenient{Path: "ResponseMessage[*]/BatchItem/ResponsePayload", Mode: LenientIgnore, Why: "w"}),
			resp(uid("k")), resp(length, uid("x"), length), ""},
		{"lenient ignore other pair", ctx(Lenient{Path: "ResponseMessage[0]/BatchItem/ResponsePayload", Mode: LenientIgnore, Why: "w"}),
			resp(uid("k")), resp(uid("x")), payload + "UniqueIdentifier"},
		{"lenient unordered", ctx(Lenient{Path: "ResponseMessage[*]/BatchItem/ResponsePayload", Mode: LenientUnordered, Why: "w"}),
			resp(uid("k"), length), resp(length, uid("k")), ""},
		{"a lenient sibling leaves the strict one its match", ctx(Lenient{Path: payload + "Attributes/CryptographicLength[0]", Mode: LenientType, Why: "w"}),
			resp(attrs(integer(ttlv.TagCryptographicLength, 999), length)), resp(attrs(length, integer(ttlv.TagCryptographicLength, 128))), ""},
		{"a sibling with a lenient descendant leaves the strict one its match", ctx(Lenient{Path: payload + "Attributes/Name[0]/NameValue", Mode: LenientType, Why: "w"}),
			resp(attrs(s(ttlv.TagName, text(ttlv.TagNameValue, "x")), s(ttlv.TagName, text(ttlv.TagNameValue, "a")))),
			resp(attrs(s(ttlv.TagName, text(ttlv.TagNameValue, "a")), s(ttlv.TagName, text(ttlv.TagNameValue, "b")))), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Compare(c.c, c.expected, c.actual)
			if c.wantPath == "" {
				assert.Nil(t, d)
				return
			}
			require.NotNil(t, d)
			assert.Equal(t, c.wantPath, d.Path, "%+v", d)
			assert.NotEmpty(t, d.Reason)
		})
	}
}

func TestCompareSymbols(t *testing.T) {
	uidSym := sym(ttlv.TagUniqueIdentifier, ttlv.TypeTextString, "$UNIQUE_IDENTIFIER_0")

	t.Run("bound on first sight, equal afterwards", func(t *testing.T) {
		c := ctx()
		require.Nil(t, Compare(c, resp(uidSym), resp(text(ttlv.TagUniqueIdentifier, "k1"))))
		assert.Equal(t, "k1", c.Bindings["$UNIQUE_IDENTIFIER_0"].Value)
		assert.Nil(t, Compare(c, resp(uidSym), resp(text(ttlv.TagUniqueIdentifier, "k1"))))
		d := Compare(c, resp(uidSym), resp(text(ttlv.TagUniqueIdentifier, "k2")))
		require.NotNil(t, d)
		assert.Equal(t, payload+"UniqueIdentifier", d.Path)
	})

	t.Run("bound with another type", func(t *testing.T) {
		c := ctx()
		c.Bindings["$SHORT_UNIQUE_IDENTIFIER"] = text(ttlv.TagUniqueIdentifier, "k1")
		expected := resp(sym(ttlv.TagShortUniqueIdentifier, ttlv.TypeByteString, "$SHORT_UNIQUE_IDENTIFIER"))
		var d *Diff
		require.NotPanics(t, func() {
			d = Compare(c, expected, resp(&ttlv.Node{Tag: ttlv.TagShortUniqueIdentifier, Type: ttlv.TypeByteString, Value: []byte("k1")}))
		})
		assert.NotNil(t, d)
	})

	t.Run("concrete children are matched first", func(t *testing.T) {
		c := ctx()
		expected := resp(attrs(sym(ttlv.TagAttributeName, ttlv.TypeTextString, "$X"), text(ttlv.TagAttributeName, "fixed")))
		actual := resp(attrs(text(ttlv.TagAttributeName, "fixed"), text(ttlv.TagAttributeName, "other")))
		require.Nil(t, Compare(c, expected, actual))
		assert.Equal(t, "other", c.Bindings["$X"].Value, "the symbol takes what the concrete child left")
	})

	t.Run("rejected tentative match does not bind", func(t *testing.T) {
		name := func(value *ttlv.Node, typ uint32) *ttlv.Node {
			return s(ttlv.TagName, value, &ttlv.Node{Tag: ttlv.TagNameType, Type: ttlv.TypeEnumeration, Value: typ})
		}
		c := ctx()
		expected := resp(attrs(name(sym(ttlv.TagNameValue, ttlv.TypeTextString, "$X"), 1)))
		actual := resp(attrs(name(text(ttlv.TagNameValue, "v"), 2)))
		require.NotNil(t, Compare(c, expected, actual))
		assert.NotContains(t, c.Bindings, "$X", "binding from the rejected candidate leaked")
	})

	timeStamp := func(v time.Time) *ttlv.Node { return resp(date(ttlv.TagTimeStamp, v)) }
	nowSym := func(s string) *ttlv.Node { return resp(sym(ttlv.TagTimeStamp, ttlv.TypeDateTime, s)) }

	t.Run("$NOW in the window", func(t *testing.T) {
		assert.Nil(t, Compare(ctx(), nowSym("$NOW"), timeStamp(t0.Add(3*time.Second))))
		assert.NotNil(t, Compare(ctx(), nowSym("$NOW"), timeStamp(t0.Add(time.Minute))))
		assert.NotNil(t, Compare(ctx(), nowSym("$NOW"), timeStamp(t0.Add(-time.Minute))))
		assert.Nil(t, Compare(ctx(), nowSym("$NOW+3600"), timeStamp(t0.Add(3600*time.Second))))
		assert.NotNil(t, Compare(ctx(), nowSym("$NOW+3600"), timeStamp(t0)))
	})

	t.Run("$NOW-3600 carried by the request must be equal", func(t *testing.T) {
		c := ctx()
		c.Bindings["$NOW-3600"] = date(ttlv.TagActivationDate, t0.Add(-3600*time.Second))
		assert.Nil(t, Compare(c, nowSym("$NOW-3600"), timeStamp(t0.Add(-3600*time.Second))))
		assert.NotNil(t, Compare(c, nowSym("$NOW-3600"), timeStamp(t0.Add(-3599*time.Second))), "inside the window but not the value sent")
	})

	t.Run("bare $NOW carried by the request still uses the window", func(t *testing.T) {
		c := ctx()
		c.Bindings["$NOW"] = date(ttlv.TagActivationDate, t0)
		assert.Nil(t, Compare(c, nowSym("$NOW"), timeStamp(t0.Add(2*time.Second))), "a server TimeStamp may be a second later")
	})

	t.Run("$NOW date-time extended", func(t *testing.T) {
		ext := func(v int64) *ttlv.Node {
			return resp(&ttlv.Node{Tag: ttlv.TagTimeStamp, Type: ttlv.TypeDateTimeExtended, Value: v})
		}
		expected := resp(sym(ttlv.TagTimeStamp, ttlv.TypeDateTimeExtended, "$NOW"))
		assert.Nil(t, Compare(ctx(), expected, ext(t0.Add(time.Second).UnixMicro())))
		assert.NotNil(t, Compare(ctx(), expected, ext(t0.Add(time.Hour).UnixMicro())))
	})
}
