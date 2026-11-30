package ttlv

import "fmt"

// Tag is a 3-byte TTLV tag: 0x42xxxx for the Specification's tags, 0x54xxxx for extensions.
type Tag uint32

var tagByName = func() map[string]Tag {
	m := make(map[string]Tag, len(tagNames))
	for t, n := range tagNames {
		m[n] = t
	}
	return m
}()

// TagByName resolves a normalized tag name (Profiles 2.1 §5.4.1.1), such as "ActivationDate".
func TagByName(name string) (Tag, bool) {
	t, ok := tagByName[name]
	return t, ok
}

// String returns the normalized name, or the hex value for a tag the Specification does not name.
func (t Tag) String() string {
	if n, ok := tagNames[t]; ok {
		return n
	}
	return fmt.Sprintf("0x%06x", uint32(t))
}
