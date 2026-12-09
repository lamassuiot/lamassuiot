package conformance

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv/kmipxml"
)

// Bindings maps a vector symbol to the actual node it stands for. The runner also stores the "$NOW±n" expressions it
// substituted into requests.
type Bindings map[string]*ttlv.Node

// Window bounds the server-generated dates of one pair: From = T0 − 5 s, To = time of the response + 5 s.
type Window struct{ From, To time.Time }

// CompareContext is what Compare needs besides the two trees.
type CompareContext struct {
	Pair     int // index of the pair in the vector, the [n] of the ResponseMessage path step
	Bindings Bindings
	Lenient  []Lenient
	Window   Window
}

// Diff is the first difference found.
type Diff struct {
	Path     string `json:"path"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Reason   string `json:"reason"`
}

// Compare compares an expected response with the actual one (CT design, "Comparison rules") and returns the first
// difference, or nil. Symbols seen for the first time are bound into c.Bindings.
func Compare(c CompareContext, expected, actual *ttlv.Node) *Diff {
	root := step{name: expected.Tag.String(), index: c.Pair, printIndex: true}
	return (&comparer{c: c}).node([]step{root}, expected, actual)
}

type step struct {
	name       string
	index      int
	printIndex bool
}

func pathString(path []step) string {
	parts := make([]string, len(path))
	for i, s := range path {
		parts[i] = s.name
		if s.printIndex {
			parts[i] += "[" + strconv.Itoa(s.index) + "]"
		}
	}
	return strings.Join(parts, "/")
}

type comparer struct{ c CompareContext }

func (m *comparer) diff(path []step, expected, actual *ttlv.Node, format string, args ...any) *Diff {
	show := func(n *ttlv.Node) string {
		if n == nil {
			return "(missing)"
		}
		return strings.TrimSpace(kmipxml.Marshal(n))
	}
	return &Diff{Path: pathString(path), Expected: show(expected), Actual: show(actual), Reason: fmt.Sprintf(format, args...)}
}

// mode returns the lenient mode declared for path, or "".
func (m *comparer) mode(path []step) LenientMode {
	for _, l := range m.c.Lenient {
		if matchPath(l.Path, path) {
			return l.Mode
		}
	}
	return ""
}

func matchPath(pattern string, path []step) bool {
	parts := strings.Split(pattern, "/")
	if len(parts) != len(path) {
		return false
	}
	for i, p := range parts {
		name, idx, hasIdx := strings.Cut(p, "[")
		if name != path[i].name {
			return false
		}
		if hasIdx {
			idx = strings.TrimSuffix(idx, "]")
			if idx != "*" && idx != strconv.Itoa(path[i].index) {
				return false
			}
		}
	}
	return true
}

func (m *comparer) optional(path []step, n *ttlv.Node) bool {
	return n.Tag == ttlv.TagServerCorrelationValue || m.mode(path) == LenientOptional || m.mode(path) == LenientIgnore
}

func (m *comparer) node(path []step, expected, actual *ttlv.Node) *Diff {
	mode := m.mode(path)
	if mode == LenientIgnore {
		return nil
	}
	if expected.Tag != actual.Tag || expected.Type != actual.Type {
		return m.diff(path, expected, actual, "tag or type differs")
	}
	if mode == LenientType || expected.Tag == ttlv.TagResultMessage || expected.Tag == ttlv.TagServerCorrelationValue {
		return nil
	}
	if expected.Symbol != "" {
		return m.symbol(path, expected, actual)
	}
	if actual.Symbol != "" {
		return m.diff(path, expected, actual, "the actual response carries a symbol")
	}
	if expected.Type != ttlv.TypeStructure {
		if !ttlv.ValueEqual(expected.Value, actual.Value) {
			return m.diff(path, expected, actual, "value differs")
		}
		return nil
	}
	if expected.Tag == ttlv.TagAttributes || mode == LenientUnordered {
		return m.unordered(path, expected, actual)
	}
	return m.ordered(path, expected, actual)
}

// childSteps names each child of parent: tag name, and its index among siblings with the same tag, printed when the
// parent has several of them.
func childSteps(path []step, parent *ttlv.Node) [][]step {
	count := map[ttlv.Tag]int{}
	for _, c := range parent.Children {
		count[c.Tag]++
	}
	seen := map[ttlv.Tag]int{}
	out := make([][]step, len(parent.Children))
	for i, c := range parent.Children {
		s := step{name: c.Tag.String(), index: seen[c.Tag], printIndex: count[c.Tag] > 1}
		seen[c.Tag]++
		out[i] = append(append([]step(nil), path...), s)
	}
	return out
}

func (m *comparer) ordered(path []step, expected, actual *ttlv.Node) *Diff {
	expPaths, actPaths := childSteps(path, expected), childSteps(path, actual)
	j := 0
	for i, e := range expected.Children {
		if j < len(actual.Children) && actual.Children[j].Tag == e.Tag {
			if d := m.node(expPaths[i], e, actual.Children[j]); d != nil {
				return d
			}
			j++
			continue
		}
		if m.optional(expPaths[i], e) {
			continue
		}
		var got *ttlv.Node
		if j < len(actual.Children) {
			got = actual.Children[j]
		}
		return m.diff(expPaths[i], e, got, "missing element (or out of order)")
	}
	for ; j < len(actual.Children); j++ {
		if m.mode(actPaths[j]) == LenientIgnore {
			continue
		}
		return m.diff(actPaths[j], nil, actual.Children[j], "unexpected element")
	}
	return nil
}

func hasSymbol(n *ttlv.Node) bool {
	if n.Symbol != "" {
		return true
	}
	for _, c := range n.Children {
		if hasSymbol(c) {
			return true
		}
	}
	return false
}

// lenientWithin reports whether path, or the path of any descendant of n, has a lenient mode.
func (m *comparer) lenientWithin(path []step, n *ttlv.Node) bool {
	if m.mode(path) != "" {
		return true
	}
	for i, p := range childSteps(path, n) {
		if m.lenientWithin(p, n.Children[i]) {
			return true
		}
	}
	return false
}

// unordered matches children as a multiset. Strict concrete children are matched first, then those with symbols,
// then those with a lenient mode on themselves or a descendant, so the looser a child the later it takes what is
// left; each candidate is tried on a copy of the bindings, committed only when it matches.
func (m *comparer) unordered(path []step, expected, actual *ttlv.Node) *Diff {
	expPaths, actPaths := childSteps(path, expected), childSteps(path, actual)
	used := make([]bool, len(actual.Children))
	rank := make([]int, len(expected.Children))
	for i, e := range expected.Children {
		switch {
		case m.lenientWithin(expPaths[i], e):
			rank[i] = 2
		case hasSymbol(e):
			rank[i] = 1
		}
	}
	var order []int
	for r := 0; r <= 2; r++ {
		for i := range expected.Children {
			if rank[i] == r {
				order = append(order, i)
			}
		}
	}
	for _, i := range order {
		e := expected.Children[i]
		matched := false
		for j, a := range actual.Children {
			if used[j] || a.Tag != e.Tag {
				continue
			}
			trial := &comparer{c: m.c}
			trial.c.Bindings = maps.Clone(m.c.Bindings)
			if trial.node(expPaths[i], e, a) == nil {
				maps.Copy(m.c.Bindings, trial.c.Bindings)
				used[j], matched = true, true
				break
			}
		}
		if !matched && !m.optional(expPaths[i], e) {
			return m.diff(expPaths[i], e, nil, "no unmatched element of the actual response is equal to it")
		}
	}
	for j, u := range used {
		if !u && m.mode(actPaths[j]) != LenientIgnore {
			return m.diff(actPaths[j], nil, actual.Children[j], "unexpected element")
		}
	}
	return nil
}

// symbol compares an expected symbolic value: "$NOW±n" against the window or the value the request carried; any
// other symbol is bound on first sight and must be equal afterwards.
func (m *comparer) symbol(path []step, expected, actual *ttlv.Node) *Diff {
	sym := expected.Symbol
	if offset, ok := nowOffset(sym); ok {
		if bound, ok := m.c.Bindings[sym]; ok && offset != 0 {
			if bound.Type != actual.Type || !ttlv.ValueEqual(bound.Value, actual.Value) {
				return m.diff(path, expected, actual, "not the %s value the request carried", sym)
			}
			return nil
		}
		t, ok := asTime(actual)
		if !ok {
			return m.diff(path, expected, actual, "%s needs a date-time", sym)
		}
		from, to := m.c.Window.From.Add(offset), m.c.Window.To.Add(offset)
		if t.Before(from) || t.After(to) {
			return m.diff(path, expected, actual, "%s outside [%s, %s]", sym, from.Format(time.RFC3339), to.Format(time.RFC3339))
		}
		return nil
	}
	bound, ok := m.c.Bindings[sym]
	if !ok {
		m.c.Bindings[sym] = actual
		return nil
	}
	if bound.Type != actual.Type || !ttlv.ValueEqual(bound.Value, actual.Value) {
		return m.diff(path, expected, actual, "%s was bound to another value", sym)
	}
	return nil
}

// nowOffset parses "$NOW", "$NOW+n" and "$NOW-n" (n in seconds).
func nowOffset(sym string) (time.Duration, bool) {
	rest, ok := strings.CutPrefix(sym, "$NOW")
	if !ok {
		return 0, false
	}
	if rest == "" {
		return 0, true
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

func asTime(n *ttlv.Node) (time.Time, bool) {
	switch v := n.Value.(type) {
	case time.Time:
		return v, n.Type == ttlv.TypeDateTime
	case int64:
		return time.UnixMicro(v), n.Type == ttlv.TypeDateTimeExtended
	}
	return time.Time{}, false
}
