package conformance

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SummaryRow counts the vectors of one profile or one source.
type SummaryRow struct {
	Group      string         `json:"group"`
	Total      int            `json:"total"`
	Pass       int            `json:"pass"`
	Planned    map[string]int `json:"planned"` // xfail planned, by phase
	Blocked    map[string]int `json:"blocked"` // xfail blocked, by reason (a vector counts once per reason)
	Skip       int            `json:"skip"`
	Unexpected int            `json:"unexpected"`
}

// VectorReport is the result of one vector next to its manifest entry.
type VectorReport struct {
	ID          string   `json:"id"`
	Source      Source   `json:"source"`
	Profiles    []string `json:"profiles,omitempty"`
	Status      Status   `json:"status"`
	Planned     string   `json:"planned,omitempty"`
	BlockedBy   []string `json:"blocked_by,omitempty"`
	Outcome     Outcome  `json:"outcome"`
	PairsPassed int      `json:"pairs_passed"`
	PairsTotal  int      `json:"pairs_total"`
	Unexpected  bool     `json:"unexpected"`
	Diff        *Diff    `json:"diff,omitempty"`
	Err         string   `json:"error,omitempty"`
}

// Report is the coverage report of one run: per profile, per source, per vector.
type Report struct {
	ByProfile []SummaryRow   `json:"by_profile"`
	BySource  []SummaryRow   `json:"by_source"`
	Vectors   []VectorReport `json:"vectors"`
}

// BuildReport joins the manifest with the results. A result is unexpected when a pass entry does not pass, or when
// an xfail entry passes.
func BuildReport(entries []Entry, results []Result) Report {
	byID := map[string]Result{}
	for _, r := range results {
		byID[r.ID] = r
	}
	profiles, sources := map[string]*SummaryRow{}, map[string]*SummaryRow{}
	row := func(m map[string]*SummaryRow, group string) *SummaryRow {
		if m[group] == nil {
			m[group] = &SummaryRow{Group: group, Planned: map[string]int{}, Blocked: map[string]int{}}
		}
		return m[group]
	}

	var r Report
	for _, e := range entries {
		res := byID[e.ID]
		v := VectorReport{ID: e.ID, Source: e.Source, Profiles: e.Profiles, Status: e.Status, Planned: e.Planned,
			BlockedBy: e.BlockedBy, Outcome: res.Outcome, PairsPassed: res.PairsPassed, PairsTotal: res.PairsTotal,
			Diff: res.Diff, Err: res.Err}
		v.Unexpected = (e.Status == StatusPass && res.Outcome != OutcomePass) || (e.Status == StatusXfail && res.Outcome == OutcomePass)
		r.Vectors = append(r.Vectors, v)

		rows := []*SummaryRow{row(sources, string(e.Source))}
		for _, p := range e.Profiles {
			rows = append(rows, row(profiles, p))
		}
		for _, s := range rows {
			s.Total++
			if res.Outcome == OutcomePass {
				s.Pass++
			}
			if v.Unexpected {
				s.Unexpected++
			}
			switch e.Status {
			case StatusSkip:
				s.Skip++
			case StatusXfail:
				if e.Planned != "" {
					s.Planned[e.Planned]++
				}
				for _, code := range e.BlockedBy {
					s.Blocked[code]++
				}
			}
		}
	}
	r.ByProfile, r.BySource = sortedRows(profiles), sortedRows(sources)
	return r
}

func sortedRows(m map[string]*SummaryRow) []SummaryRow {
	out := make([]SummaryRow, 0, len(m))
	for _, s := range m {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Group < out[j].Group })
	return out
}

// Write writes report.json and report.md into dir.
func (r Report) Write(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), data, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.md"), []byte(r.markdown()), 0o644)
}

func (r Report) markdown() string {
	var b strings.Builder
	b.WriteString("# KMIP 2.1 conformance\n\n")
	b.WriteString("Lamassu is KMIP 2.1-aligned, without a conformance claim. Planned: xfail vectors expected to pass in that " +
		"phase. Blocked: xfail vectors out of scope by design, by reason (a vector counts once per reason).\n\n")
	table := func(title string, rows []SummaryRow) {
		fmt.Fprintf(&b, "## %s\n\n| %s | Total | Pass | Planned | Blocked | Unexpected |\n|---|---|---|---|---|---|\n", title, strings.TrimPrefix(title, "By "))
		for _, s := range rows {
			fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %d |\n", s.Group, s.Total, s.Pass, counts(s.Planned), counts(s.Blocked), s.Unexpected)
		}
		b.WriteString("\n")
	}
	table("By profile", r.ByProfile)
	table("By source", r.BySource)

	b.WriteString("## Unexpected results\n\n")
	n := 0
	for _, v := range r.Vectors {
		if !v.Unexpected {
			continue
		}
		n++
		fmt.Fprintf(&b, "- **%s** (%s, %s): %d/%d pairs", v.ID, v.Status, v.Outcome, v.PairsPassed, v.PairsTotal)
		if v.Err != "" {
			fmt.Fprintf(&b, "; error: %s", v.Err)
		}
		if v.Diff != nil {
			fmt.Fprintf(&b, "; %s at `%s`\n  - expected: `%s`\n  - actual: `%s`", v.Diff.Reason, v.Diff.Path,
				oneLine(v.Diff.Expected), oneLine(v.Diff.Actual))
		}
		b.WriteString("\n")
	}
	if n == 0 {
		b.WriteString("None.\n")
	}
	return b.String()
}

func counts(m map[string]int) string {
	if len(m) == 0 {
		return "—"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
