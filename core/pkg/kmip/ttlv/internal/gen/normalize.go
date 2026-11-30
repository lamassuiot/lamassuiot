package main

import (
	"strings"
	"unicode"
)

// normalize turns a KMIP text value (tag, type or enumeration name) into its CamelCase form, following the six rules
// of Profiles 2.1 §5.4.1.1:
//  1. replace round brackets with spaces;
//  2. a non-word char followed by a letter and then a lower-case letter becomes a space;
//  3. the remaining non-word chars (except whitespace) become underscores;
//  4. digits at the start of the first word move to its end;
//  5. the first letter of each word is capitalized;
//  6. the words are joined without spaces.
func normalize(s string) string {
	s = strings.NewReplacer("(", " ", ")", " ").Replace(s)

	runes := []rune(s)
	for i, r := range runes {
		if isWord(r) || unicode.IsSpace(r) {
			continue
		}
		if i+2 < len(runes) && unicode.IsLetter(runes[i+1]) && unicode.IsLower(runes[i+2]) {
			runes[i] = ' '
		} else {
			runes[i] = '_'
		}
	}

	words := strings.Fields(string(runes))
	if len(words) > 0 {
		first := words[0]
		n := 0
		for n < len(first) && first[n] >= '0' && first[n] <= '9' {
			n++
		}
		words[0] = first[n:] + first[:n]
	}

	var b strings.Builder
	for _, w := range words {
		if w == "" {
			continue
		}
		r := []rune(w)
		r[0] = unicode.ToUpper(r[0])
		b.WriteString(string(r))
	}
	return b.String()
}

func isWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}
