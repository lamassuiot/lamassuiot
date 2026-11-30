package main

import (
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// entry is one named value of a table: a tag, an enumeration value or a mask bit.
type entry struct {
	Name  string
	Value uint32
}

// specTables are the tables read from the KMIP 2.1 Specification, with names normalized.
type specTables struct {
	Tags      []entry            // §11.56
	Enums     map[string][]entry // §11, every other enumeration, by normalized enumeration name
	EnumOrder []string           // enumeration names in the order of the Specification
	Masks     map[string][]entry // §12, by normalized mask name
}

var (
	reHeading   = regexp.MustCompile(`(?is)<h([1-3])[^>]*>(.*?)</h[1-3]>`)
	reTable     = regexp.MustCompile(`(?is)<table.*?</table>`)
	reRow       = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	reCell      = regexp.MustCompile(`(?is)<t[dh][^>]*>(.*?)</t[dh]>`)
	reSup       = regexp.MustCompile(`(?is)<sup[^>]*>(.*?)</sup>`)
	reTag       = regexp.MustCompile(`(?s)<[^>]+>`)
	reEnumTitle = regexp.MustCompile(`^11\.(\d+) (.+) Enumeration$`)
	reMaskTitle = regexp.MustCompile(`^12\.(\d+) (.+)$`)
	reHex6      = regexp.MustCompile(`^[0-9A-Fa-f]{6}$`)
	reHex8      = regexp.MustCompile(`^[0-9A-Fa-f]{8}$`)
)

// text renders an HTML fragment as plain text: <sup>n</sup> as ^n, tags removed, entities decoded, whitespace
// (non-breaking spaces included) collapsed.
func text(fragment string) string {
	s := reSup.ReplaceAllString(fragment, "^$1")
	s = reTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, " ", " ")
	return strings.Join(strings.Fields(s), " ")
}

type section struct {
	title string
	body  string
}

func sections(doc string) []section {
	locs := reHeading.FindAllStringSubmatchIndex(doc, -1)
	out := make([]section, 0, len(locs))
	for i, loc := range locs {
		end := len(doc)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		out = append(out, section{title: text(doc[loc[4]:loc[5]]), body: doc[loc[1]:end]})
	}
	return out
}

// valueTable returns the rows of the first table of body that has a "Name", "Value" header row, each as its cells'
// text. It returns nil when there is no such table.
func valueTable(body string) [][]string {
	for _, table := range reTable.FindAllString(body, -1) {
		var rows [][]string
		header := false
		for _, row := range reRow.FindAllStringSubmatch(table, -1) {
			var cells []string
			for _, c := range reCell.FindAllStringSubmatch(row[1], -1) {
				cells = append(cells, text(c[1]))
			}
			if len(cells) >= 2 && strings.EqualFold(cells[0], "Name") && strings.EqualFold(cells[1], "Value") {
				header = true
				continue
			}
			rows = append(rows, cells)
		}
		if header {
			return rows
		}
	}
	return nil
}

// entries keeps the rows whose value is a hex number of the given width, skipping reserved rows, ranges and
// extension placeholders, and normalizes their names.
func entries(rows [][]string, width *regexp.Regexp) ([]entry, error) {
	var out []entry
	for _, cells := range rows {
		if len(cells) < 2 || strings.Contains(cells[0], "Reserved") {
			continue
		}
		raw := strings.TrimPrefix(strings.ReplaceAll(cells[1], " ", ""), "0x")
		if !width.MatchString(raw) {
			continue
		}
		v, err := strconv.ParseUint(raw, 16, 32)
		if err != nil {
			return nil, fmt.Errorf("value %q of %q: %w", cells[1], cells[0], err)
		}
		out = append(out, entry{Name: normalize(cells[0]), Value: uint32(v)})
	}
	return out, nil
}

// windows1252 maps the bytes 0x80–0x9F of Windows-1252 that differ from Latin-1.
var windows1252 = map[byte]rune{
	0x80: '€', 0x82: '‚', 0x83: 'ƒ', 0x84: '„', 0x85: '…', 0x86: '†', 0x87: '‡', 0x88: 'ˆ', 0x89: '‰', 0x8A: 'Š',
	0x8B: '‹', 0x8C: 'Œ', 0x8E: 'Ž', 0x91: '‘', 0x92: '’', 0x93: '“', 0x94: '”', 0x95: '•', 0x96: '–', 0x97: '—',
	0x98: '˜', 0x99: '™', 0x9A: 'š', 0x9B: '›', 0x9C: 'œ', 0x9E: 'ž', 0x9F: 'Ÿ',
}

// toUTF8 decodes the Specification, which is Windows-1252 (a raw 0xA0 is a non-breaking space), unless it is
// already valid UTF-8.
func toUTF8(doc []byte) string {
	if utf8.Valid(doc) {
		return string(doc)
	}
	var b strings.Builder
	b.Grow(len(doc))
	for _, c := range doc {
		switch r, ok := windows1252[c]; {
		case c < 0x80:
			b.WriteByte(c)
		case ok:
			b.WriteRune(r)
		default:
			b.WriteRune(rune(c)) // Latin-1 range
		}
	}
	return b.String()
}

// parseSpec reads the tag (§11.56), enumeration (§11) and bit mask (§12) tables of the KMIP 2.1 Specification.
func parseSpec(doc []byte) (*specTables, error) {
	spec := &specTables{Enums: map[string][]entry{}, Masks: map[string][]entry{}}
	for _, s := range sections(toUTF8(doc)) {
		if m := reEnumTitle.FindStringSubmatch(s.title); m != nil {
			name := normalize(m[2])
			if m[1] == "56" {
				tags, err := entries(valueTable(s.body), reHex6)
				if err != nil {
					return nil, fmt.Errorf("tags: %w", err)
				}
				spec.Tags = tags
				continue
			}
			if _, dup := spec.Enums[name]; dup {
				return nil, fmt.Errorf("enumeration %s appears twice", name)
			}
			values, err := entries(valueTable(s.body), reHex8)
			if err != nil {
				return nil, fmt.Errorf("enumeration %s: %w", name, err)
			}
			spec.Enums[name] = values
			spec.EnumOrder = append(spec.EnumOrder, name)
			continue
		}
		if m := reMaskTitle.FindStringSubmatch(s.title); m != nil {
			name := normalize(m[2])
			values, err := entries(valueTable(s.body), reHex8)
			if err != nil {
				return nil, fmt.Errorf("mask %s: %w", name, err)
			}
			spec.Masks[name] = values
		}
	}
	if len(spec.Tags) == 0 {
		return nil, fmt.Errorf("no tag table (§11.56) found")
	}
	return spec, nil
}
