package helpers

import (
	"fmt"
	"reflect"
	"sync"
)

// AuditRedactTag marks a struct field whose value must never reach an audit
// record: `audit:"redact"`.
const AuditRedactTag = "redact"

// RedactForAudit returns a copy of v in which every field tagged
// `audit:"redact"` holds its zero value, at any depth: through pointers,
// slices, arrays, maps, interfaces and embedded structs. v itself is never
// modified. Values that cannot contain a tagged field are reused as they are,
// and unexported fields, which never reach JSON, are kept unchanged.
func RedactForAudit(v any) (out any, err error) {
	if v == nil {
		return nil, nil
	}
	// A reflect panic must not take the service down: the audit record falls
	// back to publishing without the value.
	defer func() {
		if p := recover(); p != nil {
			out, err = nil, fmt.Errorf("cannot redact %T: %v", v, p)
		}
	}()
	r := redactor{copies: map[pointerKey]reflect.Value{}}
	redacted, err := r.walk(reflect.ValueOf(v))
	if err != nil {
		return nil, err
	}
	return redacted.Interface(), nil
}

// pointerKey identifies a pointer, map or slice already walked. A slice also
// needs its length: two slices of one array may differ in it.
type pointerKey struct {
	addr uintptr
	typ  reflect.Type
	len  int
}

type redactor struct {
	// copies maps each pointer, map and slice already walked to its copy, so
	// a shared value stays shared and a cycle ends.
	copies map[pointerKey]reflect.Value
}

func (r redactor) walk(v reflect.Value) (reflect.Value, error) {
	if !mayHoldRedactedField(v.Type()) {
		return v, nil
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return v, nil
		}
		key := pointerKey{v.Pointer(), v.Type(), 0}
		if c, ok := r.copies[key]; ok {
			return c, nil
		}
		c := reflect.New(v.Type().Elem())
		r.copies[key] = c
		elem, err := r.walk(v.Elem())
		if err != nil {
			return reflect.Value{}, err
		}
		c.Elem().Set(elem)
		return c, nil
	case reflect.Interface:
		if v.IsNil() {
			return v, nil
		}
		elem, err := r.walk(v.Elem())
		if err != nil {
			return reflect.Value{}, err
		}
		c := reflect.New(v.Type()).Elem()
		c.Set(elem)
		return c, nil
	case reflect.Struct:
		c := reflect.New(v.Type()).Elem()
		c.Set(v)
		return c, r.redactFields(c)
	case reflect.Slice:
		if v.IsNil() {
			return v, nil
		}
		key := pointerKey{v.Pointer(), v.Type(), v.Len()}
		if c, ok := r.copies[key]; ok {
			return c, nil
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		r.copies[key] = c
		return c, r.walkElems(v, c)
	case reflect.Array:
		c := reflect.New(v.Type()).Elem()
		return c, r.walkElems(v, c)
	case reflect.Map:
		if v.IsNil() {
			return v, nil
		}
		key := pointerKey{v.Pointer(), v.Type(), 0}
		if c, ok := r.copies[key]; ok {
			return c, nil
		}
		c := reflect.MakeMapWithSize(v.Type(), v.Len())
		r.copies[key] = c
		for it := v.MapRange(); it.Next(); {
			elem, err := r.walk(it.Value())
			if err != nil {
				return reflect.Value{}, err
			}
			c.SetMapIndex(it.Key(), elem)
		}
		return c, nil
	}
	return reflect.Value{}, fmt.Errorf("cannot redact a value of kind %s", v.Kind())
}

// redactFields redacts the fields of the addressable struct c in place.
func (r redactor) redactFields(c reflect.Value) error {
	for i := range c.NumField() {
		field := c.Type().Field(i)
		switch {
		case field.IsExported() && field.Tag.Get("audit") == AuditRedactTag:
			c.Field(i).SetZero()
		case field.IsExported():
			elem, err := r.walk(c.Field(i))
			if err != nil {
				return fmt.Errorf("%s.%s: %w", c.Type(), field.Name, err)
			}
			c.Field(i).Set(elem)
		case field.Anonymous && mayHoldRedactedField(field.Type):
			// JSON promotes the exported fields of an embedded struct of an
			// unexported type, and reflect lets us set those fields in place.
			// An embedded pointer of an unexported type cannot be replaced.
			if field.Type.Kind() != reflect.Struct {
				return fmt.Errorf("%s.%s: cannot redact an embedded %s", c.Type(), field.Name, field.Type.Kind())
			}
			if err := r.redactFields(c.Field(i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r redactor) walkElems(from, to reflect.Value) error {
	for i := range from.Len() {
		elem, err := r.walk(from.Index(i))
		if err != nil {
			return err
		}
		to.Index(i).Set(elem)
	}
	return nil
}

var redactableTypes sync.Map // reflect.Type → bool

// mayHoldRedactedField reports whether a value of type t can contain a field
// tagged for redaction. An interface can hold anything, so it always may.
func mayHoldRedactedField(t reflect.Type) bool {
	if cached, ok := redactableTypes.Load(t); ok {
		return cached.(bool)
	}
	result := typeMayHoldRedactedField(t, map[reflect.Type]bool{})
	redactableTypes.Store(t, result)
	return result
}

// typeMayHoldRedactedField walks the type graph; visiting guards recursive
// types, whose answer is decided by their other fields.
func typeMayHoldRedactedField(t reflect.Type, visiting map[reflect.Type]bool) bool {
	if visiting[t] {
		return false
	}
	visiting[t] = true
	defer delete(visiting, t)

	switch t.Kind() {
	case reflect.Interface:
		return true
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return typeMayHoldRedactedField(t.Elem(), visiting)
	case reflect.Struct:
		for i := range t.NumField() {
			field := t.Field(i)
			// Unexported fields never reach JSON, except the promoted fields of
			// an embedded one.
			if !field.IsExported() && !field.Anonymous {
				continue
			}
			if (field.IsExported() && field.Tag.Get("audit") == AuditRedactTag) || typeMayHoldRedactedField(field.Type, visiting) {
				return true
			}
		}
	}
	return false
}
