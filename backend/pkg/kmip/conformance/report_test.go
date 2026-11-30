package conformance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildReport(t *testing.T) {
	entries := []Entry{
		{ID: "A", Source: ProfilesMandatory, Profiles: []string{"p1"}, Status: StatusPass},
		{ID: "B", Source: ProfilesMandatory, Profiles: []string{"p1"}, Status: StatusXfail, Planned: "C4"},
		{ID: "C", Source: ProfilesOptional, Profiles: []string{"p1", "p2"}, Status: StatusXfail, BlockedBy: []string{"alg:Y", "obj:X"}},
		{ID: "D", Source: TestCases, Status: StatusXfail, BlockedBy: []string{"obj:X"}},
		{ID: "E", Source: TestCases, Status: StatusPass},
	}
	results := []Result{
		{ID: "A", Outcome: OutcomePass, PairsPassed: 3, PairsTotal: 3},
		{ID: "B", Outcome: OutcomeFail, PairsPassed: 1, PairsTotal: 4, Diff: &Diff{Path: "ResponseMessage[1]", Reason: "value differs"}},
		{ID: "C", Outcome: OutcomeFail, PairsTotal: 2},
		{ID: "D", Outcome: OutcomePass, PairsPassed: 1, PairsTotal: 1},    // unexpected: xfail that passes
		{ID: "E", Outcome: OutcomeFail, PairsTotal: 1, Err: "send: down"}, // unexpected: pass that fails
	}
	r := BuildReport(entries, results)

	row := func(rows []SummaryRow, group string) SummaryRow {
		for _, x := range rows {
			if x.Group == group {
				return x
			}
		}
		t.Fatalf("no row %s", group)
		return SummaryRow{}
	}
	p1 := row(r.ByProfile, "p1")
	assert.Equal(t, 3, p1.Total)
	assert.Equal(t, 1, p1.Pass)
	assert.Equal(t, map[string]int{"C4": 1}, p1.Planned)
	assert.Equal(t, map[string]int{"alg:Y": 1, "obj:X": 1}, p1.Blocked)
	assert.Equal(t, 0, p1.Unexpected)
	assert.Equal(t, 1, row(r.ByProfile, "p2").Total)

	tc := row(r.BySource, string(TestCases))
	assert.Equal(t, 2, tc.Total)
	assert.Equal(t, 1, tc.Pass)
	assert.Equal(t, 2, tc.Unexpected)
	assert.Equal(t, map[string]int{"obj:X": 1}, tc.Blocked)

	require.Len(t, r.Vectors, 5)
	assert.True(t, r.Vectors[3].Unexpected)
	assert.True(t, r.Vectors[4].Unexpected)
	assert.False(t, r.Vectors[1].Unexpected)

	dir := t.TempDir()
	require.NoError(t, r.Write(dir))
	data, err := os.ReadFile(filepath.Join(dir, "report.json"))
	require.NoError(t, err)
	var back Report
	require.NoError(t, json.Unmarshal(data, &back))
	assert.Len(t, back.Vectors, 5)
	md, err := os.ReadFile(filepath.Join(dir, "report.md"))
	require.NoError(t, err)
	assert.Contains(t, string(md), "| p1 | 3 | 1 |")
	assert.Contains(t, string(md), "Unexpected results")
	assert.Contains(t, string(md), "send: down")
}
