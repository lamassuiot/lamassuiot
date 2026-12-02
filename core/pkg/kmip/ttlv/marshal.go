package ttlv

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// ErrMissingField: a required field of the Go struct has no child in the structure.
var ErrMissingField = errors.New("missing field")

// Unmarshal and Marshal map a Structure node to a Go struct and back. Fields are tagged `ttlv:"TagName"` or
// `ttlv:"TagName,omitempty"`; untagged fields are ignored. Go type and KMIP type:
//
//	string TextString · bool Boolean · int32 Integer · int64 LongInteger · time.Time DateTime · []byte ByteString ·
//	a uint32-kind type Enumeration, or Integer when IsMask(tag) · struct Structure · *T optional · []T repeated ·
//	*Node and []*Node raw children of that tag, kept as nodes
//
// A non-pointer, non-slice field without omitempty is required. Children whose tag no field names are ignored, so a
// newer client's additions do not break decoding. Enumeration values the Specification does not name are rejected.

var (
	timeType  = reflect.TypeOf(time.Time{})
	nodePtr   = reflect.TypeOf(&Node{})
	byteSlice = reflect.TypeOf([]byte(nil))
)

type field struct {
	index     int
	tag       Tag
	name      string
	omitempty bool
}

func fieldsOf(t reflect.Type) ([]field, error) {
	var out []field
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		spec, ok := sf.Tag.Lookup("ttlv")
		if !ok || spec == "-" {
			continue
		}
		name, opts, _ := strings.Cut(spec, ",")
		tag, ok := TagByName(name)
		if !ok {
			return nil, fmt.Errorf("ttlv: field %s: unknown tag %q", sf.Name, name)
		}
		out = append(out, field{index: i, tag: tag, name: name, omitempty: opts == "omitempty"})
	}
	return out, nil
}

// Unmarshal decodes the Structure n into the struct v points to.
func Unmarshal(n *Node, v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return errors.New("ttlv: Unmarshal needs a non-nil pointer to a struct")
	}
	if n == nil || n.Type != TypeStructure {
		return errors.New("ttlv: Unmarshal needs a Structure")
	}
	return decodeStruct(n, rv.Elem())
}

func decodeStruct(n *Node, sv reflect.Value) error {
	fields, err := fieldsOf(sv.Type())
	if err != nil {
		return err
	}
	for _, f := range fields {
		fv := sv.Field(f.index)
		children := n.All(f.tag)
		switch {
		case fv.Type() == nodePtr:
			if len(children) > 0 {
				fv.Set(reflect.ValueOf(children[0]))
			}
			continue
		case fv.Kind() == reflect.Slice && fv.Type() != byteSlice:
			s := reflect.MakeSlice(fv.Type(), 0, len(children))
			for _, c := range children {
				ev := reflect.New(fv.Type().Elem()).Elem()
				if fv.Type().Elem() == nodePtr {
					ev.Set(reflect.ValueOf(c))
				} else if err := decodeValue(c, ev, f); err != nil {
					return err
				}
				s = reflect.Append(s, ev)
			}
			if len(children) > 0 {
				fv.Set(s)
			}
			continue
		}
		if len(children) == 0 {
			if fv.Kind() == reflect.Pointer || f.omitempty {
				continue
			}
			return fmt.Errorf("%w: %s", ErrMissingField, f.name)
		}
		if fv.Kind() == reflect.Pointer {
			p := reflect.New(fv.Type().Elem())
			if err := decodeValue(children[0], p.Elem(), f); err != nil {
				return err
			}
			fv.Set(p)
			continue
		}
		if err := decodeValue(children[0], fv, f); err != nil {
			return err
		}
	}
	return nil
}

func decodeValue(n *Node, v reflect.Value, f field) error {
	mismatch := func() error {
		return fmt.Errorf("ttlv: %s: a %s cannot be decoded into %s", f.name, n.Type, v.Type())
	}
	if n.Symbol != "" {
		return fmt.Errorf("ttlv: %s: symbolic value %s", f.name, n.Symbol)
	}
	switch {
	case v.Type() == timeType:
		t, ok := n.Value.(time.Time)
		if n.Type != TypeDateTime || !ok {
			return mismatch()
		}
		v.Set(reflect.ValueOf(t))
	case v.Type() == byteSlice:
		b, ok := n.Value.([]byte)
		if n.Type != TypeByteString || !ok {
			return mismatch()
		}
		v.SetBytes(b)
	case v.Kind() == reflect.Struct:
		if n.Type != TypeStructure {
			return mismatch()
		}
		return decodeStruct(n, v)
	case v.Kind() == reflect.String:
		s, ok := n.Value.(string)
		if n.Type != TypeTextString || !ok {
			return mismatch()
		}
		v.SetString(s)
	case v.Kind() == reflect.Bool:
		b, ok := n.Value.(bool)
		if n.Type != TypeBoolean || !ok {
			return mismatch()
		}
		v.SetBool(b)
	case v.Kind() == reflect.Int32:
		i, ok := n.Value.(int32)
		if n.Type != TypeInteger || !ok {
			return mismatch()
		}
		v.SetInt(int64(i))
	case v.Kind() == reflect.Int64:
		i, ok := n.Value.(int64)
		if n.Type != TypeLongInteger || !ok {
			return mismatch()
		}
		v.SetInt(i)
	case v.Kind() == reflect.Uint32:
		u, ok := n.Value.(uint32)
		want := TypeEnumeration
		if IsMask(n.Tag) {
			want = TypeInteger
		}
		if n.Type != want || !ok {
			return mismatch()
		}
		if err := checkEnum(n.Tag, u, f.name); err != nil {
			return err
		}
		v.SetUint(uint64(u))
	default:
		return fmt.Errorf("ttlv: %s: unsupported Go type %s", f.name, v.Type())
	}
	return nil
}

func checkEnum(tag Tag, v uint32, name string) error {
	if l, ok := enumOf(tag); ok {
		if _, named := l.byValue[v]; !named {
			return fmt.Errorf("ttlv: %s: enumeration value 0x%08x is not defined", name, v)
		}
	}
	return nil
}

// Marshal encodes the struct v (or pointer to struct) as a Structure with tag.
func Marshal(tag Tag, v any) (*Node, error) {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return nil, errors.New("ttlv: Marshal needs a struct")
	}
	return encodeStruct(tag, rv)
}

func encodeStruct(tag Tag, sv reflect.Value) (*Node, error) {
	fields, err := fieldsOf(sv.Type())
	if err != nil {
		return nil, err
	}
	n := &Node{Tag: tag, Type: TypeStructure}
	for _, f := range fields {
		fv := sv.Field(f.index)
		switch {
		case fv.Type() == nodePtr:
			if !fv.IsNil() {
				n.Children = append(n.Children, fv.Interface().(*Node))
			}
			continue
		case fv.Kind() == reflect.Slice && fv.Type() != byteSlice:
			for i := 0; i < fv.Len(); i++ {
				ev := fv.Index(i)
				if ev.Type() == nodePtr {
					if !ev.IsNil() {
						n.Children = append(n.Children, ev.Interface().(*Node))
					}
					continue
				}
				c, err := encodeValue(f, ev)
				if err != nil {
					return nil, err
				}
				n.Children = append(n.Children, c)
			}
			continue
		case fv.Kind() == reflect.Pointer:
			if fv.IsNil() {
				continue
			}
			fv = fv.Elem()
		case f.omitempty && fv.IsZero():
			continue
		}
		c, err := encodeValue(f, fv)
		if err != nil {
			return nil, err
		}
		n.Children = append(n.Children, c)
	}
	return n, nil
}

func encodeValue(f field, v reflect.Value) (*Node, error) {
	leaf := func(t Type, val any) (*Node, error) { return &Node{Tag: f.tag, Type: t, Value: val}, nil }
	switch {
	case v.Type() == timeType:
		return leaf(TypeDateTime, v.Interface().(time.Time).UTC().Truncate(time.Second))
	case v.Type() == byteSlice:
		return leaf(TypeByteString, v.Bytes())
	case v.Kind() == reflect.Struct:
		return encodeStruct(f.tag, v)
	case v.Kind() == reflect.String:
		return leaf(TypeTextString, v.String())
	case v.Kind() == reflect.Bool:
		return leaf(TypeBoolean, v.Bool())
	case v.Kind() == reflect.Int32:
		return leaf(TypeInteger, int32(v.Int()))
	case v.Kind() == reflect.Int64:
		return leaf(TypeLongInteger, v.Int())
	case v.Kind() == reflect.Uint32:
		u := uint32(v.Uint())
		if IsMask(f.tag) {
			return leaf(TypeInteger, u)
		}
		if err := checkEnum(f.tag, u, f.name); err != nil {
			return nil, err
		}
		return leaf(TypeEnumeration, u)
	}
	return nil, fmt.Errorf("ttlv: %s: unsupported Go type %s", f.name, v.Type())
}
