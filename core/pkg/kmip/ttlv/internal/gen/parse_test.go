package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Specification is Windows-1252: a raw 0xA0 (non-breaking space) inside a name is a space, not a word break
// to turn into "_" ("Compromise\xa0 Date" is the Compromise Date tag).
func TestParseWindows1252(t *testing.T) {
	doc := []byte("<h2>11.56 Tag Enumeration</h2><table><tr><td>Name</td><td>Value</td></tr>" +
		"<tr><td>Compromise\xa0 Date</td><td>420020</td></tr>" +
		"<tr><td>Caf\xe9 \x96 Test</td><td>420021</td></tr></table>")
	spec, err := parseSpec(doc)
	require.NoError(t, err)
	assert.Equal(t, []entry{{"CompromiseDate", 0x420020}, {"Café_Test", 0x420021}}, spec.Tags)
}

func TestParseMiniSpec(t *testing.T) {
	html, err := os.ReadFile("testdata/mini-spec.html")
	require.NoError(t, err)

	spec, err := parseSpec(html)
	require.NoError(t, err)

	// Reserved rows and ranges are dropped; a 0x-prefixed tag value parses.
	assert.Equal(t, []entry{{"ActivationDate", 0x420001}, {"RotateInterval", 0x42016A}}, spec.Tags)

	assert.Equal(t, []entry{{"Certificate", 0x01}, {"SymmetricKey", 0x02}}, spec.Enums["ObjectType"])
	// <sup> is rendered as ^ before normalizing.
	assert.Equal(t, []entry{{"PolynomialSharingGF2_16", 0x02}, {"PolynomialSharingGF2_8", 0x04}}, spec.Enums["SplitKeyMethod"])
	// A section without a value table is an enumeration with no values.
	values, ok := spec.Enums["PKCS_11Function"]
	assert.True(t, ok)
	assert.Empty(t, values)
	assert.Equal(t, []string{"ObjectType", "PKCS_11Function", "SplitKeyMethod"}, spec.EnumOrder)

	// The value table is the one headed Name / Value, not the description table before it.
	assert.Equal(t, []entry{{"Sign", 0x01}, {"CertificateSign", 0x1000}}, spec.Masks["CryptographicUsageMask"])
}
