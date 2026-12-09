package conformance

import (
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	corpusOnce    sync.Once
	corpusVectors []VectorData
	corpusErr     error
)

func loadVectors(t *testing.T) []VectorData {
	t.Helper()
	corpusOnce.Do(func() { corpusVectors, corpusErr = LoadVectors(CorpusDir) })
	require.NoError(t, corpusErr)
	return corpusVectors
}

func loadManifestFiles(t *testing.T) ([]Entry, map[string]string) {
	t.Helper()
	entries, err := LoadManifest(ManifestFile)
	require.NoError(t, err)
	scope, err := LoadScope(ScopeFile)
	require.NoError(t, err)
	return entries, scope
}

func TestManifest(t *testing.T) {
	vectors := loadVectors(t)
	entries, scope := loadManifestFiles(t)

	t.Run("manifest on disk", func(t *testing.T) {
		for _, err := range CheckManifest(entries, vectors, scope, c4Capabilities()) {
			t.Error(err)
		}
	})

	// Each rule, broken on purpose on SKLC-M-3-21 (planned) or CS-BC-M-GCM-1-21 (blocked).
	find := func(id string) int {
		for i, e := range entries {
			if e.ID == id {
				return i
			}
		}
		t.Fatalf("%s not in the manifest", id)
		return -1
	}
	planned, blocked := find("SKLC-M-3-21"), find("CS-BC-M-GCM-1-21")
	const header = "ResponseMessage[*]/ResponseHeader"
	broken := map[string]struct {
		mutate func(es []Entry) []Entry
		want   string
	}{
		"missing entry":     {func(es []Entry) []Entry { return es[1:] }, "has no manifest entry"},
		"duplicate entry":   {func(es []Entry) []Entry { return append(es, es[0]) }, "appears twice"},
		"unknown vector":    {func(es []Entry) []Entry { e := es[0]; e.ID = "NOPE-1-21"; return append(es, e) }, "has no corpus file"},
		"wrong source":      {func(es []Entry) []Entry { es[planned].Source = TestCases; return es }, "source"},
		"wrong profiles":    {func(es []Entry) []Entry { es[planned].Profiles = nil; return es }, "profiles"},
		"xfail without why": {func(es []Entry) []Entry { es[planned].Planned = ""; return es }, "needs planned or blocked_by"},
		"unknown phase":     {func(es []Entry) []Entry { es[planned].Planned = "C9"; return es }, "is not one of"},
		"pass not declared": {func(es []Entry) []Entry { es[planned].Status, es[planned].Planned = StatusPass, ""; return es }, "does not declare"},
		"skip":              {func(es []Entry) []Entry { es[planned].Status = StatusSkip; return es }, "skip is not allowed"},
		"unknown status":    {func(es []Entry) []Entry { es[planned].Status = "maybe"; return es }, "unknown status"},
		"planned but out":   {func(es []Entry) []Entry { es[blocked].Planned = "C4"; return es }, "planned, but needs out-of-scope"},
		"blocked_by misses": {func(es []Entry) []Entry {
			twoReasons := find("CS-AC-M-3-21")
			es[twoReasons].BlockedBy = es[twoReasons].BlockedBy[:1]
			return es
		}, "blocked_by misses"},
		"blocked_by outside scope": {func(es []Entry) []Entry {
			es[planned].Planned, es[planned].BlockedBy = "", []string{"op:Create"}
			return es
		}, "not in scope.yaml"},
		"stale blocked_by": {func(es []Entry) []Entry {
			es[blocked].BlockedBy = append(es[blocked].BlockedBy, "obj:SecretData")
			return es
		}, "stale reason"},
		"bad lenient mode": {func(es []Entry) []Entry {
			es[planned].Lenient = []Lenient{{Path: header, Mode: "loose", Why: "x"}}
			return es
		}, "unknown mode"},
		"lenient without why": {func(es []Entry) []Entry {
			es[planned].Lenient = []Lenient{{Path: header, Mode: LenientType}}
			return es
		}, "need a path and a why"},
		"lenient path that names nothing": {func(es []Entry) []Entry {
			es[planned].Lenient = []Lenient{{Path: "ResponseMessage[*]/BatchItem/ResponsePaylod/UniqueIdentifier", Mode: LenientType, Why: "x"}}
			return es
		}, "names no element of the vector's expected responses"},
		"lenient path with an unclosed bracket": {func(es []Entry) []Entry {
			es[planned].Lenient = []Lenient{{Path: "ResponseMessage[*/ResponseHeader", Mode: LenientType, Why: "x"}}
			return es
		}, "malformed"},
		"lenient path with a bad index": {func(es []Entry) []Entry {
			es[planned].Lenient = []Lenient{{Path: "ResponseMessage[x]/ResponseHeader", Mode: LenientType, Why: "x"}}
			return es
		}, "malformed"},
	}
	for name, c := range broken {
		t.Run(name, func(t *testing.T) {
			es := make([]Entry, len(entries))
			for i, e := range entries {
				e.Profiles = append([]string(nil), e.Profiles...)
				e.BlockedBy = append([]string(nil), e.BlockedBy...)
				es[i] = e
			}
			errs := CheckManifest(c.mutate(es), vectors, scope, c4Capabilities())
			require.Len(t, errs, 1, "%v", errs)
			assert.Contains(t, errs[0].Error(), c.want)
		})
	}
}

// The classification of -init reproduces the rollout of the high-level design ("Rollout per phase", revised
// 2026-11-30: vectors that rely on batch options or multi-item batches are planned for C7, and EC is in scope). It is
// computed from the corpus, not read from manifest.yaml, so a change to the extractor or the phase rules shows here.
// If this fails, the differences go to the user: vectors are never re-classified by hand to fit the numbers.
func TestInitialManifestMatchesRollout(t *testing.T) {
	entries, _ := InitialManifest(loadVectors(t))

	type counts struct {
		byPhase map[string]int
		blocked int
	}
	got := map[string]*counts{"profiles": {byPhase: map[string]int{}}, "testcases": {byPhase: map[string]int{}}}
	for _, e := range entries {
		require.Equal(t, StatusXfail, e.Status, "-init writes only xfail entries")
		group := "profiles"
		if e.Source == TestCases {
			group = "testcases"
		}
		if len(e.BlockedBy) > 0 {
			got[group].blocked++
			continue
		}
		require.Contains(t, phases, e.Planned, e.ID)
		for _, p := range phases { // cumulative: a vector planned for C4 also counts at C5…
			if e.Planned <= p {
				got[group].byPhase[p]++
			}
		}
	}

	cumulative := func(c *counts) string {
		var b strings.Builder
		for _, p := range []string{"C3", "C4", "C5", "C6", "C7"} {
			b.WriteString(p + "=" + strconv.Itoa(c.byPhase[p]) + " ")
		}
		return b.String() + "blocked=" + strconv.Itoa(c.blocked)
	}
	assert.Equal(t, "C3=0 C4=10 C5=30 C6=41 C7=50 blocked=43", cumulative(got["profiles"]), "profile vectors")
	assert.Equal(t, "C3=0 C4=1 C5=5 C6=13 C7=23 blocked=87", cumulative(got["testcases"]), "Test Cases")
}

// Every xfail entry on disk carries the classification -init computes today: a rule change cannot leave the
// committed manifest stale. Entries flipped to pass by a phase are not compared.
func TestManifestMatchesClassification(t *testing.T) {
	onDisk, _ := loadManifestFiles(t)
	computed, _ := InitialManifest(loadVectors(t))
	byID := map[string]Entry{}
	for _, e := range computed {
		byID[e.ID] = e
	}
	for _, e := range onDisk {
		if e.Status != StatusXfail {
			continue
		}
		want := byID[e.ID]
		assert.Equal(t, want.Planned, e.Planned, "%s: planned", e.ID)
		assert.Equal(t, want.BlockedBy, e.BlockedBy, "%s: blocked_by", e.ID)
	}
}
