package kmipxml

import (
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type decodeCase struct {
	name    string
	xml     string
	opts    Options
	want    *ttlv.Node
	wantErr bool
}

func leaf(tag ttlv.Tag, typ ttlv.Type, v any) *ttlv.Node {
	return &ttlv.Node{Tag: tag, Type: typ, Value: v}
}

var corpusOpts = Options{AllowSymbols: true}

func decodeCases() []decodeCase {
	activation := time.Date(2001, 1, 1, 10, 0, 0, 0, time.FixedZone("", 10*3600))
	usage := ttlv.TagCryptographicUsageMask
	protocolVersion := &ttlv.Node{Tag: ttlv.TagProtocolVersion, Type: ttlv.TypeStructure, Children: []*ttlv.Node{
		leaf(ttlv.TagProtocolVersionMajor, ttlv.TypeInteger, int32(1)),
		leaf(ttlv.TagProtocolVersionMinor, ttlv.TypeInteger, int32(0)),
	}}
	return []decodeCase{
		// §5.4.1.6: the four forms of the same item.
		{name: "specific form", xml: `<ActivationDate type="DateTime" value="2001-01-01T10:00:00+10:00"/>`, want: leaf(ttlv.TagActivationDate, ttlv.TypeDateTime, activation)},
		{name: "generic form with name", xml: `<TTLV tag="0x420001" name="ActivationDate" type="DateTime" value="2001-01-01T10:00:00+10:00"/>`, want: leaf(ttlv.TagActivationDate, ttlv.TypeDateTime, activation)},
		{name: "generic form", xml: `<TTLV tag="0x420001" type="DateTime" value="2001-01-01T10:00:00+10:00"/>`, want: leaf(ttlv.TagActivationDate, ttlv.TypeDateTime, activation)},
		{name: "extension tag", xml: `<TTLV tag="0x54FFFF" type="Integer" value="1"/>`, want: leaf(ttlv.Tag(0x54ffff), ttlv.TypeInteger, int32(1))},
		{name: "generic form bad tag", xml: `<TTLV tag="54FFFF" type="Integer" value="1"/>`, wantErr: true},
		{name: "structure without type", xml: `<ProtocolVersion><ProtocolVersionMajor type="Integer" value="1"/><ProtocolVersionMinor type="Integer" value="0"/></ProtocolVersion>`, want: protocolVersion},
		{name: "structure with type", xml: `<ProtocolVersion type="Structure"><ProtocolVersionMajor type="Integer" value="1"/><ProtocolVersionMinor type="Integer" value="0"/></ProtocolVersion>`, want: protocolVersion},
		{name: "structure with value", xml: `<ProtocolVersion value="1"/>`, wantErr: true},
		{name: "leaf with children", xml: `<BatchCount type="Integer" value="1"><BatchCount type="Integer" value="1"/></BatchCount>`, wantErr: true},
		{name: "leaf without value", xml: `<BatchCount type="Integer"/>`, wantErr: true},
		{name: "unknown element", xml: `<Nope type="Integer" value="1"/>`, wantErr: true},
		{name: "unknown type", xml: `<BatchCount type="Float" value="1"/>`, wantErr: true},
		{name: "text content", xml: `<ProtocolVersion>text</ProtocolVersion>`, wantErr: true},

		{name: "integer", xml: `<BatchCount type="Integer" value="10"/>`, want: leaf(ttlv.TagBatchCount, ttlv.TypeInteger, int32(10))},
		{name: "integer hex", xml: `<BatchCount type="Integer" value="0xffffffff"/>`, want: leaf(ttlv.TagBatchCount, ttlv.TypeInteger, int32(-1))},
		{name: "integer overflow", xml: `<BatchCount type="Integer" value="2147483648"/>`, wantErr: true},
		{name: "integer short hex", xml: `<BatchCount type="Integer" value="0xfff"/>`, wantErr: true},

		// §5.4.1.6.4: masks.
		{name: "mask hex", xml: `<CryptographicUsageMask type="Integer" value="0x0000100c"/>`, want: leaf(usage, ttlv.TypeInteger, uint32(0x100c))},
		{name: "mask names", xml: `<CryptographicUsageMask type="Integer" value="Encrypt Decrypt CertificateSign"/>`, want: leaf(usage, ttlv.TypeInteger, uint32(0x100c))},
		{name: "mask mixed", xml: `<CryptographicUsageMask type="Integer" value="CertificateSign 0x00000004 0x00000008"/>`, want: leaf(usage, ttlv.TypeInteger, uint32(0x100c))},
		{name: "mask decimal", xml: `<CryptographicUsageMask type="Integer" value="4108"/>`, want: leaf(usage, ttlv.TypeInteger, uint32(0x100c))},
		{name: "mask unknown name", xml: `<CryptographicUsageMask type="Integer" value="Encrypt Nope"/>`, wantErr: true},

		{name: "long integer", xml: `<UsageLimitsCount type="LongInteger" value="-2"/>`, want: leaf(ttlv.TagUsageLimitsCount, ttlv.TypeLongInteger, int64(-2))},
		{name: "long integer hex", xml: `<UsageLimitsCount type="LongInteger" value="0xfffffffffffffffe"/>`, want: leaf(ttlv.TagUsageLimitsCount, ttlv.TypeLongInteger, int64(-2))},

		{name: "big integer zero", xml: `<Modulus type="BigInteger" value="0000000000000000"/>`, want: leaf(ttlv.TagModulus, ttlv.TypeBigInteger, big.NewInt(0))},
		{name: "big integer minus one", xml: `<Modulus type="BigInteger" value="FFFFFFFFFFFFFFFF"/>`, want: leaf(ttlv.TagModulus, ttlv.TypeBigInteger, big.NewInt(-1))},
		{name: "big integer odd", xml: `<Modulus type="BigInteger" value="FFF"/>`, wantErr: true},
		{name: "big integer not 8 bytes", xml: `<Modulus type="BigInteger" value="00"/>`, wantErr: true},

		{name: "enumeration name", xml: `<ObjectType type="Enumeration" value="SymmetricKey"/>`, want: leaf(ttlv.TagObjectType, ttlv.TypeEnumeration, uint32(2))},
		{name: "enumeration hex", xml: `<ObjectType type="Enumeration" value="0x00000002"/>`, want: leaf(ttlv.TagObjectType, ttlv.TypeEnumeration, uint32(2))},
		{name: "enumeration unknown", xml: `<ObjectType type="Enumeration" value="Nope"/>`, wantErr: true},

		{name: "boolean", xml: `<BatchOrderOption type="Boolean" value="true"/>`, want: leaf(ttlv.TagBatchOrderOption, ttlv.TypeBoolean, true)},
		{name: "text string", xml: `<AttributeName type="TextString" value="Cryptographic Algorithm"/>`, want: leaf(ttlv.TagAttributeName, ttlv.TypeTextString, "Cryptographic Algorithm")},
		{name: "byte string", xml: `<MACSignature type="ByteString" value="C50F77"/>`, want: leaf(ttlv.TagMACSignature, ttlv.TypeByteString, []byte{0xC5, 0x0F, 0x77})},
		{name: "byte string empty", xml: `<MACSignature type="ByteString" value=""/>`, want: leaf(ttlv.TagMACSignature, ttlv.TypeByteString, []byte{})},
		{name: "byte string odd", xml: `<MACSignature type="ByteString" value="ABC"/>`, wantErr: true},
		{name: "date-time without zone", xml: `<ArchiveDate type="DateTime" value="2001-01-01T10:00:00"/>`, wantErr: true},
		{name: "interval", xml: `<Offset type="Interval" value="27"/>`, want: leaf(ttlv.TagOffset, ttlv.TypeInterval, uint32(27))},
		{name: "date-time extended", xml: `<ActivationDate type="DateTimeExtended" value="2"/>`, want: leaf(ttlv.TagActivationDate, ttlv.TypeDateTimeExtended, int64(2))},

		// Symbols of the test vectors.
		{name: "symbol in corpus", xml: `<ActivationDate type="DateTime" value="$NOW"/>`, opts: corpusOpts, want: &ttlv.Node{Tag: ttlv.TagActivationDate, Type: ttlv.TypeDateTime, Symbol: "$NOW"}},
		{name: "symbol in production", xml: `<ActivationDate type="DateTime" value="$NOW"/>`, wantErr: true},
		{name: "text symbol in production", xml: `<UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>`, wantErr: true},

		// Corpus errata (CT design, "Spec and corpus errata").
		{name: "NotAuthorized in corpus", xml: `<ResultReason type="Enumeration" value="NotAuthorized"/>`, opts: corpusOpts, want: leaf(ttlv.TagResultReason, ttlv.TypeEnumeration, uint32(0x39))},
		{name: "NotAuthorized in production", xml: `<ResultReason type="Enumeration" value="NotAuthorized"/>`, wantErr: true},
		{name: "ContentCommitment in corpus", xml: `<CryptographicUsageMask type="Integer" value="Sign ContentCommitment"/>`, opts: corpusOpts, want: leaf(usage, ttlv.TypeInteger, uint32(0x41))},
		{name: "ContentCommitment in production", xml: `<CryptographicUsageMask type="Integer" value="Sign ContentCommitment"/>`, wantErr: true},

		{name: "namespace", xml: `<BatchCount xmlns="urn:oasis:tc:kmip:xmlns" type="Integer" value="1"/>`, want: leaf(ttlv.TagBatchCount, ttlv.TypeInteger, int32(1))},
		{name: "foreign namespace", xml: `<BatchCount xmlns="urn:x" type="Integer" value="1"/>`, wantErr: true},
	}
}

func TestXMLDecodeRules(t *testing.T) {
	for _, c := range decodeCases() {
		t.Run(c.name, func(t *testing.T) {
			got, err := Decode(strings.NewReader(c.xml), c.opts)
			if c.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.True(t, ttlv.Equal(c.want, got[0]), "got %s", Marshal(got[0]))
		})
	}
}

// Nesting is bounded, so a deep document is an error and not a fatal stack overflow (C8 decodes untrusted bodies).
func TestXMLDecodeDepthLimit(t *testing.T) {
	nested := func(depth int) string {
		return strings.Repeat("<Attributes>", depth) + strings.Repeat("</Attributes>", depth)
	}
	_, err := Decode(strings.NewReader(nested(MaxDepth)), Options{})
	assert.NoError(t, err)
	_, err = Decode(strings.NewReader(nested(MaxDepth+1)), Options{})
	assert.ErrorContains(t, err, "nesting")
	_, err = Decode(strings.NewReader("<KMIP>"+nested(MaxDepth)+"</KMIP>"), Options{})
	assert.NoError(t, err, "the <KMIP> wrapper does not count")
	_, err = Decode(strings.NewReader(strings.Repeat("<Attributes>", 3_000_000)), Options{})
	assert.ErrorContains(t, err, "nesting", "an unterminated deep document stops early")
}

func TestXMLDecodeKMIPFile(t *testing.T) {
	doc := `<KMIP>
<!-- notice -->
<RequestMessage><BatchCount type="Integer" value="1"/></RequestMessage>
<ResponseMessage><BatchCount type="Integer" value="1"/></ResponseMessage>
</KMIP>`
	got, err := Decode(strings.NewReader(doc), Options{})
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, ttlv.TagRequestMessage, got[0].Tag)
	assert.Equal(t, ttlv.TagResponseMessage, got[1].Tag)

	_, err = Decode(strings.NewReader(`<KMIP><RequestMessage>`), Options{})
	assert.Error(t, err, "truncated document")
}
