package kmipxml

import (
	"bytes"
	"math/big"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every decodable case survives Encode then Decode unchanged.
func TestXMLEncodeRoundTrip(t *testing.T) {
	for _, c := range decodeCases() {
		if c.wantErr {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			require.NoError(t, Encode(&buf, c.want))
			back, err := Decode(&buf, c.opts)
			require.NoError(t, err, buf.String())
			require.Len(t, back, 1)
			assert.True(t, ttlv.Equal(c.want, back[0]), "encoded as %s", buf.String())
		})
	}
}

func TestXMLEncodeForms(t *testing.T) {
	mask := leaf(ttlv.TagCryptographicUsageMask, ttlv.TypeInteger, uint32(0x100c|0x40))
	assert.Equal(t, `<CryptographicUsageMask type="Integer" value="Encrypt Decrypt CertificateSign 0x00000040"/>`, strings.TrimSpace(Marshal(mask)))

	ext := leaf(ttlv.Tag(0x54ffff), ttlv.TypeEnumeration, uint32(0x80000001))
	assert.Equal(t, `<TTLV tag="0x54ffff" type="Enumeration" value="0x80000001"/>`, strings.TrimSpace(Marshal(ext)))

	big1 := leaf(ttlv.TagModulus, ttlv.TypeBigInteger, new(big.Int).Lsh(big.NewInt(1), 64)) // needs 9 bytes → 16
	assert.Equal(t, `<Modulus type="BigInteger" value="00000000000000010000000000000000"/>`, strings.TrimSpace(Marshal(big1)))

	text := leaf(ttlv.TagAttributeName, ttlv.TypeTextString, `a "b" <c> & d`)
	back, err := Decode(strings.NewReader(Marshal(text)), Options{})
	require.NoError(t, err)
	assert.True(t, ttlv.Equal(text, back[0]))

	assert.Error(t, Encode(&bytes.Buffer{}, leaf(ttlv.TagBatchCount, ttlv.TypeInteger, "ten")), "value of the wrong Go type")
}
