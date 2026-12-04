package conformance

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

func vectorByID(t *testing.T, id string) Vector {
	t.Helper()
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)
	for _, v := range vectors {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("vector %s not in the corpus", id)
	return Vector{}
}

// The oracle target, a server that answers exactly what the vectors expect, passes all 203 vectors; mutating one
// value, type, element or order of its answer makes the vector fail.
func TestRunnerOracle(t *testing.T) {
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)
	require.Len(t, vectors, 203)

	for _, v := range vectors {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			pairs := vectorPairs(t, v.ID)
			r := Run(context.Background(), v, nil, newOracle(pairs, nil), time.Now)
			assert.Equal(t, OutcomePass, r.Outcome, "%+v %s", r.Diff, r.Err)
			assert.Equal(t, len(pairs), r.PairsTotal)
			assert.Equal(t, r.PairsTotal, r.PairsPassed)
		})
	}
}

func TestRunnerOracleMutations(t *testing.T) {
	v := vectorByID(t, "SKLC-M-1-21")
	firstItem := func(resp *ttlv.Node) *ttlv.Node { return resp.Child(ttlv.TagBatchItem) }
	mutations := map[string]func(pair int, resp *ttlv.Node){
		"value": func(_ int, resp *ttlv.Node) {
			firstItem(resp).Child(ttlv.TagResultStatus).Value = uint32(kmip.StatusOperationFailed)
		},
		"type": func(_ int, resp *ttlv.Node) {
			uid := firstItem(resp).Child(ttlv.TagResponsePayload).Child(ttlv.TagUniqueIdentifier)
			uid.Type, uid.Value = ttlv.TypeByteString, []byte("x")
		},
		"element": func(_ int, resp *ttlv.Node) {
			item := firstItem(resp)
			item.Children = item.Children[:len(item.Children)-1] // drops ResponsePayload
		},
		"order": func(_ int, resp *ttlv.Node) {
			h := resp.Child(ttlv.TagResponseHeader)
			h.Children[0], h.Children[1] = h.Children[1], h.Children[0]
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			r := Run(context.Background(), v, nil, newOracle(vectorPairs(t, v.ID), mutate), time.Now)
			assert.Equal(t, OutcomeFail, r.Outcome)
			require.NotNil(t, r.Diff)
			assert.Equal(t, 0, r.PairsPassed)
			assert.Contains(t, r.Diff.Path, "ResponseMessage[0]")
		})
	}
}

type failingTarget struct{}

func (failingTarget) Send(context.Context, *ttlv.Node) (*ttlv.Node, error) {
	return nil, errors.New("down")
}
func (failingTarget) Capabilities() Capabilities { return Capabilities{} }

func TestRunnerTransportError(t *testing.T) {
	r := Run(context.Background(), vectorByID(t, "SKLC-M-1-21"), nil, failingTarget{}, time.Now)
	assert.Equal(t, OutcomeFail, r.Outcome)
	assert.Contains(t, r.Err, "down")
	assert.Nil(t, r.Diff)
}

func TestSubstitute(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	b := Bindings{"$UNIQUE_IDENTIFIER_0": text(ttlv.TagUniqueIdentifier, "k1")}
	req := s(ttlv.TagRequestMessage,
		sym(ttlv.TagUniqueIdentifier, ttlv.TypeTextString, "$UNIQUE_IDENTIFIER_0"),
		sym(ttlv.TagActivationDate, ttlv.TypeDateTime, "$NOW-3600"),
		sym(ttlv.TagTimeStamp, ttlv.TypeDateTimeExtended, "$NOW"),
		sym(ttlv.TagUniqueIdentifier, ttlv.TypeTextString, "$UNIQUE_IDENTIFIER_RANDOM_0"),
		sym(ttlv.TagTicketValue, ttlv.TypeByteString, "$TICKET_VALUE"))

	out, err := substitute(req, b, at)
	require.NoError(t, err)
	assert.Equal(t, "k1", out.Children[0].Value)
	assert.Equal(t, at.Add(-time.Hour), out.Children[1].Value)
	assert.Equal(t, at.UnixMicro(), out.Children[2].Value)
	assert.Len(t, out.Children[3].Value, 36, "random UUID")
	assert.Len(t, out.Children[4].Value, 16, "random bytes")
	for _, c := range out.Children {
		assert.Empty(t, c.Symbol)
	}
	assert.Equal(t, at.Add(-time.Hour), b["$NOW-3600"].Value, "request $NOW expressions are bound")
	assert.Same(t, out.Children[3], b["$UNIQUE_IDENTIFIER_RANDOM_0"])
	assert.NotEmpty(t, req.Children[0].Symbol, "the template is not modified")

	_, err = substitute(s(ttlv.TagRequestMessage, sym(ttlv.TagBatchCount, ttlv.TypeInteger, "$COUNT")), Bindings{}, at)
	assert.Error(t, err, "no value can be generated for an Integer symbol")

	b = Bindings{"$X": text(ttlv.TagUniqueIdentifier, "k1")}
	_, err = substitute(s(ttlv.TagRequestMessage, sym(ttlv.TagTicketValue, ttlv.TypeByteString, "$X")), b, at)
	assert.Error(t, err, "symbol bound with another type")
}
