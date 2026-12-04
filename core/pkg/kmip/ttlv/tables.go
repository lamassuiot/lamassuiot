package ttlv

//go:generate go run ./internal/gen -out tables_gen.go

// named is one row of a generated table.
type named struct {
	name  string
	value uint32
}

type lookup struct {
	byName  map[string]uint32
	byValue map[uint32]string
}

func newLookup(rows []named) lookup {
	l := lookup{byName: make(map[string]uint32, len(rows)), byValue: make(map[uint32]string, len(rows))}
	for _, r := range rows {
		l.byName[r.name] = r.value
		l.byValue[r.value] = r.name
	}
	return l
}

var enumLookups = func() map[string]lookup {
	m := make(map[string]lookup, len(enumerations)+1)
	for name, rows := range enumerations {
		m[name] = newLookup(rows)
	}
	tags := make([]named, 0, len(tagNames))
	for t, n := range tagNames {
		tags = append(tags, named{n, uint32(t)})
	}
	m["Tag"] = newLookup(tags)
	return m
}()

var maskLookups = func() map[Tag]lookup {
	m := make(map[Tag]lookup, len(masks))
	for t, rows := range masks {
		m[t] = newLookup(rows)
	}
	return m
}()

func enumOf(t Tag) (lookup, bool) {
	name, ok := tagEnumeration[t]
	if !ok {
		return lookup{}, false
	}
	l, ok := enumLookups[name]
	return l, ok
}

// EnumByName resolves a normalized enumeration name in the table of tag t's enumeration.
func EnumByName(t Tag, name string) (uint32, bool) {
	l, ok := enumOf(t)
	if !ok {
		return 0, false
	}
	v, ok := l.byName[name]
	return v, ok
}

// EnumName returns the normalized name of value v of tag t's enumeration.
func EnumName(t Tag, v uint32) (string, bool) {
	l, ok := enumOf(t)
	if !ok {
		return "", false
	}
	n, ok := l.byValue[v]
	return n, ok
}

// IsMask reports whether tag t is one of the bit masks of §12, encoded as an Integer.
func IsMask(t Tag) bool {
	_, ok := masks[t]
	return ok
}

// MaskByNames ORs the bits named in names. It fails if t is not a mask or a name is unknown.
func MaskByNames(t Tag, names []string) (uint32, bool) {
	l, ok := maskLookups[t]
	if !ok {
		return 0, false
	}
	var v uint32
	for _, n := range names {
		bit, ok := l.byName[n]
		if !ok {
			return 0, false
		}
		v |= bit
	}
	return v, true
}

// MaskNames splits v into the names of its known bits, in ascending bit order, and the bits with no name.
func MaskNames(t Tag, v uint32) (names []string, rest uint32) {
	rest = v
	for _, r := range masks[t] { // generated in ascending value order
		if r.value != 0 && rest&r.value == r.value {
			names = append(names, r.name)
			rest &^= r.value
		}
	}
	return names, rest
}
