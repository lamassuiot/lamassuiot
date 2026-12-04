package conformance

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv/kmipxml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The only names of the corpus that the 2.1 tables do not resolve, and the only files that use them (CT design,
// "Spec and corpus errata"). A new one fails the test.
var corpusErrata = map[string][]string{
	"ResultReason=NotAuthorized":               {"TC-DLOGIN-11-21", "TC-DLOGIN-13-21", "TC-DLOGIN-2-21", "TC-DLOGIN-5-21", "TC-DLOGIN-7-21", "TC-DLOGIN-9-21"},
	"CryptographicUsageMask=ContentCommitment": {"TC-CERTATTR-1-21", "TC-PKCS12-1-21"},
}

// Every tag, enumeration and mask name in the 203 files resolves in the generated tables. The raw XML is scanned,
// independently of the codec.
func TestTablesAgainstCorpus(t *testing.T) {
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)

	errata := map[string][]string{}
	for _, v := range vectors {
		data, err := os.ReadFile(v.Path)
		require.NoError(t, err)
		dec := xml.NewDecoder(bytes.NewReader(data))
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			require.NoError(t, err, v.ID)
			start, ok := tok.(xml.StartElement)
			if !ok || start.Name.Local == "KMIP" {
				continue
			}
			tag, ok := ttlv.TagByName(start.Name.Local)
			if !assert.True(t, ok, "%s: unknown tag %s", v.ID, start.Name.Local) {
				continue
			}
			var typ, value string
			for _, a := range start.Attr {
				switch a.Name.Local {
				case "type":
					typ = a.Value
				case "value":
					value = a.Value
				}
			}
			if strings.HasPrefix(value, "$") {
				continue
			}
			switch {
			case typ == "Enumeration" && !strings.HasPrefix(value, "0x"):
				if _, ok := ttlv.EnumByName(tag, value); !ok {
					key := tag.String() + "=" + value
					errata[key] = appendOnce(errata[key], v.ID)
				}
			case typ == "Integer" && ttlv.IsMask(tag):
				for _, c := range strings.Fields(value) {
					if strings.HasPrefix(c, "0x") || isDecimal(c) {
						continue
					}
					if _, ok := ttlv.MaskByNames(tag, []string{c}); !ok {
						key := tag.String() + "=" + c
						errata[key] = appendOnce(errata[key], v.ID)
					}
				}
			}
		}
	}
	assert.Equal(t, corpusErrata, errata)
}

// decode → encode → decode is identical for every message of the corpus.
func TestXMLRoundTrip(t *testing.T) {
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)

	messages := 0
	for _, v := range vectors {
		msgs, err := v.Messages()
		require.NoError(t, err, v.ID)
		for i, m := range msgs {
			var buf bytes.Buffer
			require.NoError(t, kmipxml.Encode(&buf, m), "%s message %d", v.ID, i)
			back, err := kmipxml.Decode(&buf, kmipxml.Options{AllowSymbols: true})
			require.NoError(t, err, "%s message %d", v.ID, i)
			require.Len(t, back, 1)
			assert.True(t, ttlv.Equal(m, back[0]), "%s message %d changed in the round trip", v.ID, i)
			messages++
		}
	}
	assert.Equal(t, 2566, messages)
}

func appendOnce(ids []string, id string) []string {
	for _, x := range ids {
		if x == id {
			return ids
		}
	}
	return append(ids, id)
}

func isDecimal(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}
