package cryptomarks

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeState struct {
	state    *models.CryptoPolicyState
	locked   bool
	sets     int
	unlocked bool
}

func (f *fakeState) Get(context.Context) (*models.CryptoPolicyState, error) { return f.state, nil }
func (f *fakeState) Set(_ context.Context, s models.CryptoPolicyState) error {
	f.sets++
	f.state = &s
	return nil
}
func (f *fakeState) TryLock(context.Context) (func(), bool, error) {
	if f.locked {
		return func() {}, false, nil
	}
	return func() { f.unlocked = true }, true, nil
}

func quietLogger() *logrus.Entry {
	l := logrus.New()
	l.SetOutput(io.Discard)
	return logrus.NewEntry(l)
}

var opts = config.CryptoMarksRecompute{BatchSize: 2, Pause: time.Millisecond}

func strictPolicy() models.CryptoPolicy {
	rules := keypolicy.DefaultRestricted()
	return models.CryptoPolicy{RestrictedAlgorithms: rules, Hash: keypolicy.Hash(rules), Baseline: keypolicy.BaselineV4}
}

// pagedTarget serves objs in pages and records the patched ids.
func pagedTarget(objs []Object, failID string) (Target, *[]string, *int) {
	patched := []string{}
	pages := 0
	return Target{
		Name: "keys",
		Page: func(_ context.Context, bookmark string, size int) ([]Object, string, error) {
			pages++
			start := 0
			if bookmark != "" {
				start = int(bookmark[0] - '0')
			}
			end := min(start+size, len(objs))
			next := ""
			if end < len(objs) {
				next = string(rune('0' + end))
			}
			return objs[start:end], next, nil
		},
		Patch: func(_ context.Context, id string, patches []models.PatchOperation) error {
			if id == failID {
				return errors.New("boom")
			}
			patched = append(patched, id)
			return nil
		},
	}, &patched, &pages
}

func TestRecomputeSkipsWhenStateMatches(t *testing.T) {
	p := strictPolicy()
	state := &fakeState{state: &models.CryptoPolicyState{PolicyHash: p.Hash, Baseline: p.Baseline}}
	target, _, pages := pagedTarget([]Object{{ID: "a", Algorithm: "RSA", Size: 2048}}, "")
	sum, err := Recompute(context.Background(), quietLogger(), state, p, []Target{target}, opts)
	require.NoError(t, err)
	assert.True(t, sum.Ran)
	assert.Zero(t, *pages)
	assert.Zero(t, state.sets)
	assert.True(t, state.unlocked)
}

func TestRecomputeSkipsUnchangedObjects(t *testing.T) {
	p := strictPolicy()
	marked := keypolicy.Marks(p.RestrictedAlgorithms, "ECDSA", 384)
	objs := []Object{
		{ID: "a", Algorithm: "RSA", Size: 2048, Metadata: map[string]any{}},
		{ID: "b", Algorithm: "ECDSA", Size: 384, Metadata: marked},
		{ID: "c", Algorithm: "AES", Size: 128},
	}
	state := &fakeState{state: &models.CryptoPolicyState{PolicyHash: "old", Baseline: "v4"}}
	target, patched, pages := pagedTarget(objs, "")
	sum, err := Recompute(context.Background(), quietLogger(), state, p, []Target{target}, opts)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "c"}, *patched)
	assert.Equal(t, 2, *pages)
	assert.Equal(t, 2, sum.Patched["keys"])
	assert.Equal(t, 1, sum.Unchanged["keys"])
	require.NotNil(t, state.state)
	assert.Equal(t, p.Hash, state.state.PolicyHash)
	assert.Equal(t, "v4", state.state.Baseline)
}

func TestRecomputeRetriesAfterAFailedPatch(t *testing.T) {
	p := strictPolicy()
	objs := []Object{{ID: "a", Algorithm: "RSA", Size: 2048}, {ID: "b", Algorithm: "RSA", Size: 1024}, {ID: "c", Algorithm: "ECDSA", Size: 256}}
	state := &fakeState{}
	target, patched, _ := pagedTarget(objs, "b")
	sum, err := Recompute(context.Background(), quietLogger(), state, p, []Target{target}, opts)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "c"}, *patched)
	assert.Equal(t, 1, sum.Failed["keys"])
	assert.Zero(t, state.sets, "a failed patch stores no state: the next start retries")
}

func TestRecomputeNotLeader(t *testing.T) {
	state := &fakeState{locked: true}
	target, _, pages := pagedTarget([]Object{{ID: "a", Algorithm: "RSA", Size: 2048}}, "")
	sum, err := Recompute(context.Background(), quietLogger(), state, strictPolicy(), []Target{target}, opts)
	require.NoError(t, err)
	assert.False(t, sum.Ran)
	assert.Zero(t, *pages)
}

func TestRecomputeSkipsObjectsWithoutSpec(t *testing.T) {
	objs := []Object{{ID: "a"}}
	target, patched, _ := pagedTarget(objs, "")
	state := &fakeState{}
	sum, err := Recompute(context.Background(), quietLogger(), state, strictPolicy(), []Target{target}, opts)
	require.NoError(t, err)
	assert.Empty(t, *patched)
	assert.Equal(t, 1, sum.Unchanged["keys"])
	assert.Equal(t, 1, state.sets)
}
