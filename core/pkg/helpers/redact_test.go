package helpers

import (
	"crypto/x509"
	"encoding/json"
	"math/big"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

type redactSecret struct {
	Name   string
	Secret string `audit:"redact"`
}

type redactEmbedded struct {
	redactSecret
	Other string
}

type redactNested struct {
	Ptr       *redactSecret
	Slice     []redactSecret
	Array     [1]redactSecret
	Map       map[string]any
	Any       any
	Inner     struct{ S redactSecret }
	Embedded  redactEmbedded
	Untouched string
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func TestRedactForAuditZeroesTaggedFields(t *testing.T) {
	in := redactSecret{Name: "n", Secret: "s"}

	out, err := RedactForAudit(in)

	require.NoError(t, err)
	require.JSONEq(t, `{"Name":"n","Secret":""}`, marshal(t, out))
	require.Equal(t, "s", in.Secret, "the caller's value is not mutated")
}

func TestRedactForAuditReachesNestedValues(t *testing.T) {
	secret := func() redactSecret { return redactSecret{Name: "n", Secret: "s"} }
	shared := secret()
	in := &redactNested{
		Ptr:       &shared,
		Slice:     []redactSecret{secret()},
		Array:     [1]redactSecret{secret()},
		Map:       map[string]any{"k": secret(), "p": &redactSecret{Name: "n", Secret: "s"}},
		Any:       secret(),
		Embedded:  redactEmbedded{redactSecret: secret(), Other: "o"},
		Untouched: "u",
	}
	in.Inner.S = secret()

	out, err := RedactForAudit(in)

	require.NoError(t, err)
	encoded := marshal(t, out)
	require.NotContains(t, encoded, `"Secret":"s"`)
	require.Contains(t, encoded, `"Untouched":"u"`)
	require.Contains(t, encoded, `"Other":"o"`)
	require.Equal(t, "s", shared.Secret, "the caller's value is not mutated")
	require.Equal(t, "s", in.Map["k"].(redactSecret).Secret)
}

func TestRedactForAuditLeavesUntaggedValuesAsIs(t *testing.T) {
	cert := &x509.Certificate{SerialNumber: big.NewInt(42), Raw: []byte{1, 2, 3}}
	in := map[string]any{"cert": cert, "n": 1}

	out, err := RedactForAudit(in)

	require.NoError(t, err)
	require.JSONEq(t, marshal(t, in), marshal(t, out))
}

type redactNode struct {
	Next   *redactNode
	Secret string `audit:"redact"`
}

func TestRedactForAuditHandlesSharedPointersAndNils(t *testing.T) {
	shared := &redactSecret{Secret: "s"}
	out, err := RedactForAudit([]*redactSecret{shared, shared, nil})
	require.NoError(t, err)
	redacted := out.([]*redactSecret)
	require.Empty(t, redacted[0].Secret)
	require.Same(t, redacted[0], redacted[1], "a shared pointer stays shared")
	require.Nil(t, redacted[2])

	cycle := &redactNode{Secret: "s"}
	cycle.Next = cycle
	out, err = RedactForAudit(cycle)
	require.NoError(t, err)
	node := out.(*redactNode)
	require.Empty(t, node.Secret)
	require.Same(t, node, node.Next)

	for _, nilValue := range []any{nil, (*redactSecret)(nil), map[string]any(nil), redactNested{}} {
		_, err := RedactForAudit(nilValue)
		require.NoError(t, err)
	}
}

type redactHidden struct {
	Visible string
	hidden  redactSecret
}

// Unexported fields never reach JSON, so they are kept as they are.
func TestRedactForAuditKeepsUnexportedFields(t *testing.T) {
	in := redactHidden{Visible: "v", hidden: redactSecret{Secret: "s"}}

	out, err := RedactForAudit(in)

	require.NoError(t, err)
	require.Equal(t, in, out)
}

type redactEmbeddedPointer struct {
	*redactSecret
}

// An embedded pointer of an unexported type would promote the secret to JSON,
// but it cannot be replaced: the redaction fails rather than leak it.
func TestRedactForAuditFailsOnAnEmbeddedPointerItCannotReplace(t *testing.T) {
	_, err := RedactForAudit(redactEmbeddedPointer{&redactSecret{Secret: "s"}})

	require.Error(t, err)
}

// A map or slice that holds itself must not loop forever: the redaction ends
// and keeps the cycle, as it does for pointers.
func TestRedactForAuditHandlesMapsAndSlicesThatHoldThemselves(t *testing.T) {
	m := map[string]any{"secret": redactSecret{Secret: "s"}}
	m["self"] = m
	out, err := RedactForAudit(m)
	require.NoError(t, err)
	redacted := out.(map[string]any)
	require.Empty(t, redacted["secret"].(redactSecret).Secret)
	require.Equal(t, reflect.ValueOf(redacted).Pointer(), reflect.ValueOf(redacted["self"]).Pointer())

	s := []any{redactSecret{Secret: "s"}, nil}
	s[1] = s
	out, err = RedactForAudit(s)
	require.NoError(t, err)
	require.Empty(t, out.([]any)[0].(redactSecret).Secret)
}
