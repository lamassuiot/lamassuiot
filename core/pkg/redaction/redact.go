// Package redaction prepares structured fields for diagnostics. Never use its
// output for persistence or transport.
package redaction

import (
	"log/slog"
	"reflect"
	"sync"
	"time"
)

const Mask = "*************"

type field struct {
	index     int
	name      string
	sensitive bool
}

var fields sync.Map // reflect.Type -> []field

func logFields(t reflect.Type) []field {
	if cached, ok := fields.Load(t); ok {
		return cached.([]field)
	}
	var result []field
	for i := range t.NumField() {
		f := t.Field(i)
		// fmt can descend into private containers without calling their
		// formatters. Never return such a container in the log projection.
		sensitive := f.Tag.Get("sensitive") == "true"
		if !f.IsExported() {
			sensitive = sensitive || f.Type.Implements(reflect.TypeFor[slog.LogValuer]())
			switch f.Type.Kind() {
			case reflect.Struct, reflect.Pointer, reflect.Interface, reflect.Map, reflect.Array, reflect.Slice:
				sensitive = true
			}
		}
		if f.IsExported() || sensitive {
			result = append(result, field{i, f.Name, sensitive})
		}
	}
	fields.Store(t, result)
	return result
}

// Redact masks sensitive:"true" fields, including those nested in containers.
// It never writes to the original. Ordinary values keep their original types
// and formatters. Bound depth and total work even for cyclic or shared graphs.
func Redact(value any) any {
	budget := 4096
	result, _ := project(reflect.ValueOf(value), 32, &budget)
	return result
}

func project(v reflect.Value, depth int, budget *int) (any, bool) {
	if !v.IsValid() {
		return nil, false
	}
	if depth == 0 || *budget <= 0 {
		return Mask, true
	}
	*budget--
	original := v.Interface()
	// time.Time has a private location pointer but is an atomic log value.
	if _, ok := original.(time.Time); ok {
		return original, false
	}
	// Respect credentials that explicitly return the mask from LogValue.
	if _, ok := original.(slog.LogValuer); ok && slog.AnyValue(original).Resolve().Equal(slog.StringValue(Mask)) {
		return Mask, true
	}
	// Formatters render errors through Error(), never their private fields;
	// projecting wrapped errors would replace the cause with the mask.
	if _, ok := original.(error); ok {
		return original, false
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil, false
		}
		if result, changed := project(v.Elem(), depth-1, budget); changed {
			return result, true
		}
	case reflect.Struct:
		var out map[string]any
		fs := logFields(v.Type())
		for i, f := range fs {
			var item any = Mask
			changed := f.sensitive
			if !changed {
				item, changed = project(v.Field(f.index), depth-1, budget)
			}
			if changed && out == nil {
				out = make(map[string]any, len(fs))
				for _, prev := range fs[:i] {
					out[prev.name] = v.Field(prev.index).Interface()
				}
			}
			if out != nil {
				out[f.name] = item
			}
		}
		if out != nil {
			return out, true
		}
	case reflect.Slice, reflect.Array:
		if v.Len() > *budget {
			return Mask, true
		}
		var out []any
		for i := range v.Len() {
			item, changed := project(v.Index(i), depth-1, budget)
			if changed && out == nil {
				out = make([]any, v.Len())
				for j := range i {
					out[j] = v.Index(j).Interface()
				}
			}
			if out != nil {
				out[i] = item
			}
		}
		if out != nil {
			return out, true
		}
	case reflect.Map:
		// Do not stringify keys that could themselves carry credentials.
		key := v.Type().Key()
		if v.Len() > *budget || key.Kind() != reflect.String || key.Implements(reflect.TypeFor[slog.LogValuer]()) {
			return Mask, true
		}
		out := make(map[string]any, v.Len())
		changed := false
		iter := v.MapRange()
		for iter.Next() {
			item, masked := project(iter.Value(), depth-1, budget)
			out[iter.Key().String()] = item
			changed = changed || masked
		}
		if changed {
			return out, true
		}
	}
	return original, false
}
