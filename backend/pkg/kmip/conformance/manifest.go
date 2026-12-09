package conformance

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"gopkg.in/yaml.v3"
)

// Status of a vector in the manifest.
type Status string

const (
	StatusPass  Status = "pass"
	StatusXfail Status = "xfail"
	StatusSkip  Status = "skip"
)

// LenientMode is how the comparator treats a path declared lenient.
type LenientMode string

const (
	LenientType      LenientMode = "type"      // value compared by type only
	LenientOptional  LenientMode = "optional"  // may be missing; compared normally if present
	LenientIgnore    LenientMode = "ignore"    // subtree not compared
	LenientUnordered LenientMode = "unordered" // children as a multiset
)

// Lenient is a comparator exception for one vector, with its reason.
type Lenient struct {
	Path string      `yaml:"path"`
	Mode LenientMode `yaml:"mode"`
	Why  string      `yaml:"why"`
}

// Entry records the decision on one vector. What it needs is computed, not stored.
type Entry struct {
	ID        string    `yaml:"id"`
	Source    Source    `yaml:"source"`
	Profiles  []string  `yaml:"profiles,omitempty,flow"`
	Status    Status    `yaml:"status"`
	Planned   string    `yaml:"planned,omitempty"`
	BlockedBy []string  `yaml:"blocked_by,omitempty,flow"`
	Lenient   []Lenient `yaml:"lenient,omitempty"`
}

// ScopeEntry is one out-of-scope need code with the reason taken from the high-level design.
type ScopeEntry struct {
	Code string `yaml:"code"`
	Why  string `yaml:"why"`
}

// Files of the manifest, relative to this package.
const (
	ManifestFile = "manifest.yaml"
	ScopeFile    = "scope.yaml"
)

func decodeStrict(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// LoadManifest reads manifest.yaml; unknown fields are errors.
func LoadManifest(path string) ([]Entry, error) {
	var entries []Entry
	return entries, decodeStrict(path, &entries)
}

// LoadScope reads scope.yaml into code → reason.
func LoadScope(path string) (map[string]string, error) {
	var list []ScopeEntry
	if err := decodeStrict(path, &list); err != nil {
		return nil, err
	}
	scope := make(map[string]string, len(list))
	for _, e := range list {
		if _, dup := scope[e.Code]; dup {
			return nil, fmt.Errorf("%s: code %s appears twice", path, e.Code)
		}
		scope[e.Code] = e.Why
	}
	return scope, nil
}

// WriteYAML writes v with a header comment.
func WriteYAML(path, header string, v any) error {
	var b bytes.Buffer
	b.WriteString(header)
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return err
	}
	return os.WriteFile(path, b.Bytes(), 0o644)
}

// VectorData is a corpus vector with its pairs and computed needs.
type VectorData struct {
	Vector
	Pairs []Pair
	Needs NeedSet
}

// LoadVectors decodes every vector of the corpus and computes its needs.
func LoadVectors(dir string) ([]VectorData, error) {
	vectors, err := LoadCorpus(dir)
	if err != nil {
		return nil, err
	}
	out := make([]VectorData, 0, len(vectors))
	for _, v := range vectors {
		msgs, err := v.Messages()
		if err != nil {
			return nil, err
		}
		pairs, err := Pairs(msgs)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v.ID, err)
		}
		out = append(out, VectorData{Vector: v, Pairs: pairs, Needs: Needs(pairs)})
	}
	return out, nil
}

// InitialManifest classifies every vector: xfail blocked by its out-of-scope needs, or xfail planned for the phase
// expected to make it pass. It also returns the scope catalog of the out-of-scope needs found.
func InitialManifest(vectors []VectorData) ([]Entry, []ScopeEntry) {
	scope := map[string]string{}
	entries := make([]Entry, 0, len(vectors))
	for _, v := range vectors {
		e := Entry{ID: v.ID, Source: v.Source, Profiles: ProfilesFor(v.ID), Status: StatusXfail}
		for _, code := range v.Needs.Sorted() {
			if outOfScope(code) {
				e.BlockedBy = append(e.BlockedBy, code)
				scope[code] = whyOutOfScope(code)
			}
		}
		if len(e.BlockedBy) == 0 {
			e.Planned = PlannedPhase(v.Needs, v.Pairs)
		}
		entries = append(entries, e)
	}
	codes := make([]string, 0, len(scope))
	for c := range scope {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	list := make([]ScopeEntry, 0, len(codes))
	for _, c := range codes {
		list = append(list, ScopeEntry{Code: c, Why: scope[c]})
	}
	return entries, list
}

// CheckManifest applies the manifest rules of the CT design and returns every violation.
func CheckManifest(entries []Entry, vectors []VectorData, scope map[string]string, caps Capabilities) []error {
	var errs []error
	fail := func(id, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", id, fmt.Sprintf(format, args...)))
	}

	byID := map[string]VectorData{}
	for _, v := range vectors {
		byID[v.ID] = v
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if seen[e.ID] {
			fail(e.ID, "appears twice in the manifest")
			continue
		}
		seen[e.ID] = true
		v, ok := byID[e.ID]
		if !ok {
			fail(e.ID, "has no corpus file")
			continue
		}
		if e.Source != v.Source {
			fail(e.ID, "source %s, the file is in %s", e.Source, v.Source)
		}
		if !slices.Equal(e.Profiles, ProfilesFor(e.ID)) {
			fail(e.ID, "profiles %v, want %v", e.Profiles, ProfilesFor(e.ID))
		}

		var blocked []string
		for _, code := range v.Needs.Sorted() {
			if _, ok := scope[code]; ok {
				blocked = append(blocked, code)
			}
		}
		switch e.Status {
		case StatusPass:
			if len(e.BlockedBy) > 0 {
				fail(e.ID, "pass with blocked_by")
			}
			if missing := caps.Missing(v.Needs); len(missing) > 0 {
				fail(e.ID, "pass, but the target does not declare %v", missing)
			}
			if len(blocked) > 0 {
				fail(e.ID, "pass, but needs out-of-scope %v", blocked)
			}
		case StatusXfail:
			if e.Planned == "" && len(e.BlockedBy) == 0 {
				fail(e.ID, "xfail needs planned or blocked_by")
			}
			if e.Planned != "" && !slices.Contains(phases, e.Planned) {
				fail(e.ID, "planned %q is not one of %v", e.Planned, phases)
			}
			if e.Planned != "" && len(blocked) > 0 {
				fail(e.ID, "planned, but needs out-of-scope %v", blocked)
			}
			for _, code := range blocked {
				if !slices.Contains(e.BlockedBy, code) {
					fail(e.ID, "blocked_by misses %s, an out-of-scope need", code)
				}
			}
			for _, code := range e.BlockedBy {
				if !v.Needs.Has(code) {
					fail(e.ID, "blocked_by %s is not a need of the vector (stale reason)", code)
				} else if _, ok := scope[code]; !ok {
					fail(e.ID, "blocked_by %s is not in scope.yaml: an in-scope need is planned, not blocked", code)
				}
			}
		case StatusSkip:
			fail(e.ID, "skip is not allowed: every vector can be run")
		default:
			fail(e.ID, "unknown status %q", e.Status)
		}
		for _, l := range e.Lenient {
			switch l.Mode {
			case LenientType, LenientOptional, LenientIgnore, LenientUnordered:
			default:
				fail(e.ID, "lenient %s: unknown mode %q", l.Path, l.Mode)
			}
			if strings.TrimSpace(l.Path) == "" || strings.TrimSpace(l.Why) == "" {
				fail(e.ID, "lenient entries need a path and a why")
				continue
			}
			if !wellFormedPath(l.Path) {
				fail(e.ID, "lenient %s: malformed path: tag names separated by /, each optionally followed by [n] or [*]", l.Path)
			} else if v, ok := byID[e.ID]; ok && !namesExpectedElement(l.Path, v.Pairs) {
				fail(e.ID, "lenient %s: names no element of the vector's expected responses", l.Path)
			}
		}
	}
	for _, v := range vectors {
		if !seen[v.ID] {
			fail(v.ID, "has no manifest entry")
		}
	}
	return errs
}

// wellFormedPath reports whether a lenient path is tag names separated by "/", each optionally followed by "[n]" or
// "[*]". matchPath reads anything else as a path that never matches, which would silently disable the waiver.
func wellFormedPath(pattern string) bool {
	for _, part := range strings.Split(pattern, "/") {
		name, idx, hasIdx := strings.Cut(part, "[")
		if name == "" || strings.ContainsAny(name, "]*") {
			return false
		}
		if !hasIdx {
			continue
		}
		idx, closed := strings.CutSuffix(idx, "]")
		if !closed {
			return false
		}
		if idx == "*" {
			continue
		}
		if n, err := strconv.Atoi(idx); err != nil || n < 0 || strconv.Itoa(n) != idx {
			return false
		}
	}
	return true
}

// namesExpectedElement reports whether pattern matches the path of an element of one of the expected responses, named
// as Compare names it.
func namesExpectedElement(pattern string, pairs []Pair) bool {
	var walk func(path []step, n *ttlv.Node) bool
	walk = func(path []step, n *ttlv.Node) bool {
		if matchPath(pattern, path) {
			return true
		}
		for i, p := range childSteps(path, n) {
			if walk(p, n.Children[i]) {
				return true
			}
		}
		return false
	}
	for i, p := range pairs {
		if walk([]step{{name: p.Response.Tag.String(), index: i, printIndex: true}}, p.Response) {
			return true
		}
	}
	return false
}
