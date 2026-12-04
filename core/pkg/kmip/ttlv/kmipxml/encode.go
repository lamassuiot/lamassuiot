package kmipxml

import (
	"bufio"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Encode writes n in the specific form (<ActivationDate type="DateTime" value="…"/>), indented by two spaces per
// level. A tag the Specification does not name is written in the generic form (<TTLV tag="0x54ffff" …/>).
func Encode(w io.Writer, n *ttlv.Node) error {
	bw := bufio.NewWriter(w)
	if err := encode(bw, n, 0); err != nil {
		return err
	}
	return bw.Flush()
}

// Marshal returns the encoding of n, or an XML comment with the error, for diffs and logs.
func Marshal(n *ttlv.Node) string {
	var b strings.Builder
	if err := Encode(&b, n); err != nil {
		return fmt.Sprintf("<!-- %s -->", err)
	}
	return b.String()
}

func encode(w *bufio.Writer, n *ttlv.Node, depth int) error {
	if n == nil {
		return fmt.Errorf("kmipxml: nil node")
	}
	indent := strings.Repeat("  ", depth)
	name, known := tagName(n.Tag)
	open := indent + "<" + name
	if !known {
		open += fmt.Sprintf(` tag="0x%06x"`, uint32(n.Tag))
	}

	if n.Type == ttlv.TypeStructure {
		if !known {
			open += ` type="Structure"`
		}
		if len(n.Children) == 0 {
			_, err := w.WriteString(open + "/>\n")
			return err
		}
		if _, err := w.WriteString(open + ">\n"); err != nil {
			return err
		}
		for _, c := range n.Children {
			if err := encode(w, c, depth+1); err != nil {
				return err
			}
		}
		_, err := w.WriteString(indent + "</" + name + ">\n")
		return err
	}

	value := n.Symbol
	if value == "" {
		v, err := formatValue(n)
		if err != nil {
			return fmt.Errorf("kmipxml: %s: %w", n.Tag, err)
		}
		value = v
	}
	var esc strings.Builder
	if err := xml.EscapeText(&esc, []byte(value)); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%s type=%q value=\"%s\"/>\n", open, n.Type.String(), esc.String())
	return err
}

func tagName(t ttlv.Tag) (string, bool) {
	if _, ok := ttlv.TagByName(t.String()); ok {
		return t.String(), true
	}
	return "TTLV", false
}

func formatValue(n *ttlv.Node) (string, error) {
	switch n.Type {
	case ttlv.TypeInteger:
		if ttlv.IsMask(n.Tag) {
			var v uint32
			switch x := n.Value.(type) {
			case uint32:
				v = x
			case int32:
				v = uint32(x)
			default:
				return "", wrongType(n)
			}
			return formatMask(n.Tag, v), nil
		}
		if v, ok := n.Value.(int32); ok {
			return strconv.FormatInt(int64(v), 10), nil
		}
	case ttlv.TypeLongInteger, ttlv.TypeDateTimeExtended:
		if v, ok := n.Value.(int64); ok {
			return strconv.FormatInt(v, 10), nil
		}
	case ttlv.TypeBigInteger:
		if v, ok := n.Value.(*big.Int); ok && v != nil {
			return formatBigInteger(v), nil
		}
	case ttlv.TypeEnumeration:
		if v, ok := n.Value.(uint32); ok {
			if name, ok := ttlv.EnumName(n.Tag, v); ok {
				return name, nil
			}
			return fmt.Sprintf("0x%08x", v), nil
		}
	case ttlv.TypeBoolean:
		if v, ok := n.Value.(bool); ok {
			return strconv.FormatBool(v), nil
		}
	case ttlv.TypeTextString:
		if v, ok := n.Value.(string); ok {
			return v, nil
		}
	case ttlv.TypeByteString:
		if v, ok := n.Value.([]byte); ok {
			return strings.ToUpper(hex.EncodeToString(v)), nil
		}
	case ttlv.TypeDateTime:
		if v, ok := n.Value.(time.Time); ok {
			return v.Format(time.RFC3339), nil
		}
	case ttlv.TypeInterval:
		if v, ok := n.Value.(uint32); ok {
			return strconv.FormatUint(uint64(v), 10), nil
		}
	default:
		return "", fmt.Errorf("unknown type %s", n.Type)
	}
	return "", wrongType(n)
}

func wrongType(n *ttlv.Node) error {
	return fmt.Errorf("value %T does not fit type %s", n.Value, n.Type)
}

func formatMask(tag ttlv.Tag, v uint32) string {
	if v == 0 {
		return "0"
	}
	names, rest := ttlv.MaskNames(tag, v)
	if rest != 0 {
		names = append(names, fmt.Sprintf("0x%08x", rest))
	}
	return strings.Join(names, " ")
}

// formatBigInteger writes v as big-endian two's complement, padded to a multiple of 8 bytes (§5.4.1.6.6).
func formatBigInteger(v *big.Int) string {
	size := 8
	for {
		limit := new(big.Int).Lsh(big.NewInt(1), uint(8*size-1)) // values fit in [-limit, limit)
		if v.Cmp(limit) < 0 && v.Cmp(new(big.Int).Neg(limit)) >= 0 {
			break
		}
		size += 8
	}
	u := new(big.Int).Set(v)
	if v.Sign() < 0 {
		u.Add(u, new(big.Int).Lsh(big.NewInt(1), uint(8*size)))
	}
	b := u.FillBytes(make([]byte, size))
	return strings.ToUpper(hex.EncodeToString(b))
}
