// Package ttlv is the KMIP message layer independent of the encoding: a node tree, and the tag, enumeration and mask
// tables of the KMIP 2.1 Specification, generated from it (tables_gen.go). Codecs (XML, JSON) translate to and from
// this tree.
//
// It imports only the standard library and core/pkg/kmip, so the KMS, its endpoint and a future SDK client can all use
// it.
package ttlv

import (
	"bytes"
	"math/big"
	"time"
)

// Node is one TTLV item. Value is canonical, whatever the encoding it came from:
//
//	Integer int32 (uint32 for a mask tag) · LongInteger int64 · BigInteger *big.Int · Enumeration uint32 ·
//	Boolean bool · TextString string · ByteString []byte · DateTime time.Time · Interval uint32 ·
//	DateTimeExtended int64 (microseconds) · Structure nil (Children instead)
//
// Symbol holds a symbolic value of the OASIS test vectors ("$UNIQUE_IDENTIFIER_0", "$NOW-3600"); Value is then nil.
// Production decoding never sets it.
type Node struct {
	Tag      Tag
	Type     Type
	Value    any
	Children []*Node
	Symbol   string
}

// Child returns the first direct child with tag t, or nil.
func (n *Node) Child(t Tag) *Node {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Tag == t {
			return c
		}
	}
	return nil
}

// All returns every direct child with tag t.
func (n *Node) All(t Tag) []*Node {
	if n == nil {
		return nil
	}
	var out []*Node
	for _, c := range n.Children {
		if c.Tag == t {
			out = append(out, c)
		}
	}
	return out
}

// Equal reports whether two trees have the same tags, types, symbols, values and children, in order. Date-times are
// equal when they are the same instant.
func Equal(a, b *Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Tag != b.Tag || a.Type != b.Type || a.Symbol != b.Symbol || len(a.Children) != len(b.Children) {
		return false
	}
	if !ValueEqual(a.Value, b.Value) {
		return false
	}
	for i := range a.Children {
		if !Equal(a.Children[i], b.Children[i]) {
			return false
		}
	}
	return true
}

// ValueEqual compares two canonical values (see Node).
func ValueEqual(a, b any) bool {
	switch x := a.(type) {
	case time.Time:
		y, ok := b.(time.Time)
		return ok && x.Equal(y)
	case *big.Int:
		y, ok := b.(*big.Int)
		return ok && (x == nil) == (y == nil) && (x == nil || x.Cmp(y) == 0)
	case []byte:
		y, ok := b.([]byte)
		return ok && bytes.Equal(x, y)
	default:
		return a == b
	}
}
