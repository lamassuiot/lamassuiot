package helpers

import "regexp"

// generatedKeyName matches the names Lamassu gives the keys it creates for CAs and certificates:
// "Key For CA CN=<cn>", "Key For CA CN=<cn> (imported)" and "Key For Cert CN=<cn>".
var generatedKeyName = regexp.MustCompile(`^Key For (CA|Cert) CN=`)

// IsGeneratedKeyName reports whether name has the form of a name Lamassu generates. Key names are unique (KMIP 2.1
// §4.32): a generated name that is already taken gets a suffix instead of failing (C2 design, "Names").
func IsGeneratedKeyName(name string) bool {
	return generatedKeyName.MatchString(name)
}

// SuffixKeyName disambiguates a generated name with the first 8 characters of the key's id: "name · 3f2a9c1e".
func SuffixKeyName(name, id string) string {
	if len(id) > 8 {
		id = id[:8]
	}
	return name + " · " + id
}
