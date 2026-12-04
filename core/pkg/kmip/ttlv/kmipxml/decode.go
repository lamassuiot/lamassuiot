// Package kmipxml is the XML encoding of KMIP messages (Profiles 2.1 §5.4.1), the format of the OASIS test vectors
// and of `POST /kmip` with `Content-Type: text/xml`.
package kmipxml

import (
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Namespace is the optional XML namespace of KMIP elements (§5.4.1.6).
const Namespace = "urn:oasis:tc:kmip:xmlns"

// MaxDepth bounds the nesting of a message (the <KMIP> wrapper of a test file not counted); KMIP messages stay
// far below it, and a deeper document is rejected instead of exhausting the stack.
const MaxDepth = 64

// Options tunes Decode. The zero value is production decoding: symbolic values ("$…") and the corpus errata are
// rejected. AllowSymbols is for the OASIS test corpus only.
type Options struct {
	AllowSymbols bool
}

// Decode reads a <KMIP> document (whose child elements are the messages) or a single message.
func Decode(r io.Reader, opts Options) ([]*ttlv.Node, error) {
	d := decoder{xml: xml.NewDecoder(r), opts: opts}
	start, err := d.nextStart()
	if err != nil {
		return nil, err
	}
	if start == nil {
		return nil, errors.New("kmipxml: empty document")
	}
	if start.Name.Local != "KMIP" {
		n, err := d.element(*start)
		if err != nil {
			return nil, err
		}
		return []*ttlv.Node{n}, nil
	}
	if err := checkNamespace(start.Name); err != nil {
		return nil, err
	}
	var msgs []*ttlv.Node
	for {
		child, end, err := d.child()
		if err != nil {
			return nil, err
		}
		if end {
			return msgs, nil
		}
		msgs = append(msgs, child)
	}
}

type decoder struct {
	xml   *xml.Decoder
	opts  Options
	depth int
}

func (d *decoder) errorf(format string, args ...any) error {
	line, col := d.xml.InputPos()
	return fmt.Errorf("kmipxml: line %d col %d: %s", line, col, fmt.Sprintf(format, args...))
}

// nextStart skips the prologue (declaration, comments, whitespace) up to the first element.
func (d *decoder) nextStart() (*xml.StartElement, error) {
	for {
		tok, err := d.xml.Token()
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("kmipxml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return &t, nil
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, d.errorf("text outside an element")
			}
		}
	}
}

// child returns the next child element of the current element, or end=true at its end tag.
func (d *decoder) child() (*ttlv.Node, bool, error) {
	for {
		tok, err := d.xml.Token()
		if err != nil {
			return nil, false, fmt.Errorf("kmipxml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n, err := d.element(t)
			return n, false, err
		case xml.EndElement:
			return nil, true, nil
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, false, d.errorf("text content is not allowed")
			}
		}
	}
}

func checkNamespace(name xml.Name) error {
	if name.Space != "" && name.Space != Namespace {
		return fmt.Errorf("kmipxml: element %s in namespace %q", name.Local, name.Space)
	}
	return nil
}

func (d *decoder) element(start xml.StartElement) (*ttlv.Node, error) {
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > MaxDepth {
		return nil, d.errorf("nesting deeper than %d elements", MaxDepth)
	}
	if err := checkNamespace(start.Name); err != nil {
		return nil, err
	}
	var typeAttr, valueAttr, tagAttr *string
	for i := range start.Attr {
		a := &start.Attr[i]
		switch a.Name.Local {
		case "type":
			typeAttr = &a.Value
		case "value":
			valueAttr = &a.Value
		case "tag":
			tagAttr = &a.Value
		}
	}

	n := &ttlv.Node{Type: ttlv.TypeStructure}
	switch {
	case start.Name.Local == "TTLV":
		if tagAttr == nil {
			return nil, d.errorf("TTLV element without a tag")
		}
		tag, err := parseHexTag(*tagAttr)
		if err != nil {
			return nil, d.errorf("%v", err)
		}
		n.Tag = tag
	default:
		tag, ok := ttlv.TagByName(start.Name.Local)
		if !ok {
			return nil, d.errorf("unknown tag %s", start.Name.Local)
		}
		n.Tag = tag
	}
	if typeAttr != nil {
		typ, ok := ttlv.TypeByName(*typeAttr)
		if !ok {
			return nil, d.errorf("%s: unknown type %q", n.Tag, *typeAttr)
		}
		n.Type = typ
	}

	if n.Type == ttlv.TypeStructure {
		if valueAttr != nil {
			return nil, d.errorf("%s: a Structure has no value", n.Tag)
		}
		for {
			c, end, err := d.child()
			if err != nil {
				return nil, err
			}
			if end {
				return n, nil
			}
			n.Children = append(n.Children, c)
		}
	}

	if valueAttr == nil {
		return nil, d.errorf("%s: %s without a value", n.Tag, n.Type)
	}
	if err := d.value(n, *valueAttr); err != nil {
		return nil, d.errorf("%s: %v", n.Tag, err)
	}
	if c, end, err := d.child(); err != nil {
		return nil, err
	} else if !end {
		return nil, d.errorf("%s: a %s has no children (found %s)", n.Tag, n.Type, c.Tag)
	}
	return n, nil
}

func parseHexTag(s string) (ttlv.Tag, error) {
	if !strings.HasPrefix(s, "0x") || len(s) != 8 {
		return 0, fmt.Errorf("tag %q is not 0x followed by 6 hex digits", s)
	}
	v, err := strconv.ParseUint(s[2:], 16, 32)
	if err != nil {
		return 0, fmt.Errorf("tag %q: %w", s, err)
	}
	return ttlv.Tag(v), nil
}

func (d *decoder) value(n *ttlv.Node, s string) error {
	if strings.HasPrefix(s, "$") {
		if !d.opts.AllowSymbols {
			return fmt.Errorf("symbolic value %q is only allowed in the test corpus", s)
		}
		n.Symbol = s
		return nil
	}

	var err error
	switch n.Type {
	case ttlv.TypeInteger:
		if ttlv.IsMask(n.Tag) {
			n.Value, err = d.mask(n.Tag, s)
		} else {
			n.Value, err = parseInt32(s)
		}
	case ttlv.TypeLongInteger:
		n.Value, err = parseInt64(s)
	case ttlv.TypeBigInteger:
		n.Value, err = parseBigInteger(s)
	case ttlv.TypeEnumeration:
		n.Value, err = d.enumeration(n.Tag, s)
	case ttlv.TypeBoolean:
		n.Value, err = strconv.ParseBool(s)
		if err == nil && s != "true" && s != "false" && s != "1" && s != "0" {
			err = fmt.Errorf("boolean %q", s)
		}
	case ttlv.TypeTextString:
		n.Value = s
	case ttlv.TypeByteString:
		if len(s)%2 != 0 {
			return fmt.Errorf("byte string %q has an odd number of hex digits", s)
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			return fmt.Errorf("byte string: %w", err)
		}
		n.Value = b
	case ttlv.TypeDateTime:
		n.Value, err = time.Parse(time.RFC3339, s) // requires a time zone (§5.4.1.6.11)
	case ttlv.TypeInterval:
		var v uint64
		v, err = strconv.ParseUint(s, 10, 32)
		n.Value = uint32(v)
	case ttlv.TypeDateTimeExtended:
		n.Value, err = strconv.ParseInt(s, 10, 64)
	default:
		return fmt.Errorf("type %s", n.Type)
	}
	return err
}

func parseInt32(s string) (int32, error) {
	if strings.HasPrefix(s, "0x") {
		if len(s) != 10 {
			return 0, fmt.Errorf("integer %q: hex must have 8 digits", s)
		}
		v, err := strconv.ParseUint(s[2:], 16, 32)
		return int32(uint32(v)), err
	}
	v, err := strconv.ParseInt(s, 10, 32)
	return int32(v), err
}

func parseInt64(s string) (int64, error) {
	if strings.HasPrefix(s, "0x") {
		if len(s) != 18 {
			return 0, fmt.Errorf("long integer %q: hex must have 16 digits", s)
		}
		v, err := strconv.ParseUint(s[2:], 16, 64)
		return int64(v), err
	}
	return strconv.ParseInt(s, 10, 64)
}

func parseHex32(s string) (uint32, bool) {
	if !strings.HasPrefix(s, "0x") || len(s) != 10 {
		return 0, false
	}
	v, err := strconv.ParseUint(s[2:], 16, 32)
	return uint32(v), err == nil
}

// parseBigInteger reads big-endian two's complement hex, a multiple of 8 bytes long (§5.4.1.6.6).
func parseBigInteger(s string) (*big.Int, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(s)%2 != 0 {
		return nil, fmt.Errorf("big integer %q is not hex", s)
	}
	if len(b) == 0 || len(b)%8 != 0 {
		return nil, fmt.Errorf("big integer %q is not a multiple of 8 bytes", s)
	}
	v := new(big.Int).SetBytes(b)
	if b[0]&0x80 != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(b))))
	}
	return v, nil
}

func (d *decoder) enumeration(tag ttlv.Tag, s string) (uint32, error) {
	if v, ok := parseHex32(s); ok {
		return v, nil
	}
	if v, ok := ttlv.EnumByName(tag, s); ok {
		return v, nil
	}
	if d.opts.AllowSymbols {
		if v, ok := corpusEnumErrata[tag][s]; ok {
			return v, nil
		}
	}
	return 0, fmt.Errorf("unknown enumeration value %q", s)
}

// mask reads a mask as a plain integer or as space-separated components, each a name or 8-digit hex (§5.4.1.6.4).
func (d *decoder) mask(tag ttlv.Tag, s string) (uint32, error) {
	if v, err := strconv.ParseInt(s, 10, 32); err == nil {
		return uint32(int32(v)), nil
	}
	var v uint32
	parts := strings.Fields(s)
	if len(parts) == 0 {
		return 0, fmt.Errorf("empty mask")
	}
	for _, c := range parts {
		if bit, ok := parseHex32(c); ok {
			v |= bit
			continue
		}
		if bit, ok := ttlv.MaskByNames(tag, []string{c}); ok {
			v |= bit
			continue
		}
		if bit, ok := corpusMaskErrata[tag][c]; ok && d.opts.AllowSymbols {
			v |= bit
			continue
		}
		return 0, fmt.Errorf("unknown mask component %q", c)
	}
	return v, nil
}
