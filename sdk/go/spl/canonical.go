package spl

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errCanonical = errors.New("request cannot be canonicalized")

// CanonicalRequest encodes the request as the UTF-8 JSON used in a holder proof.
func CanonicalRequest(req map[string]any) ([]byte, error) {
	if req == nil {
		return []byte("{}"), nil
	}
	var out strings.Builder
	if err := writeCanonical(&out, req, make(map[uintptr]bool)); err != nil {
		return nil, err
	}
	return []byte(out.String()), nil
}

func writeQuoted(out *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		return errCanonical
	}
	out.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			out.WriteByte('\\')
			out.WriteRune(r)
		case r < 0x20:
			fmt.Fprintf(out, "\\u%04x", r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
	return nil
}

func writeCanonical(out *strings.Builder, value any, active map[uintptr]bool) error {
	const limit = 9007199254740991
	v := reflect.ValueOf(value)
	switch n := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(n))
	case string:
		return writeQuoted(out, n)
	case int, int8, int16, int32, int64:
		i := v.Int()
		if i < -limit || i > limit {
			return errCanonical
		}
		out.WriteString(strconv.FormatInt(i, 10))
	case uint, uint8, uint16, uint32, uint64:
		if v.Uint() > limit {
			return errCanonical
		}
		out.WriteString(strconv.FormatUint(v.Uint(), 10))
	case float32, float64:
		f := v.Float()
		if math.Abs(f) > limit || math.Trunc(f) != f {
			return errCanonical
		}
		out.WriteString(strconv.FormatInt(int64(f), 10))
	default:
		// Track just the current path so shared subtrees remain valid.
		if v.Kind() == reflect.Map || v.Kind() == reflect.Slice {
			if v.IsNil() {
				out.WriteString("null")
				return nil
			}
			id := v.Pointer()
			if active[id] {
				return errCanonical
			}
			active[id] = true
			defer delete(active, id)
		}
		switch v.Kind() {
		case reflect.Map:
			if v.Type().Key().Kind() != reflect.String {
				return errCanonical
			}
			keys := v.MapKeys()
			// UTF-8 byte order agrees with Unicode code point order.
			sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
			out.WriteByte('{')
			for i, key := range keys {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := writeQuoted(out, key.String()); err != nil {
					return err
				}
				out.WriteByte(':')
				if err := writeCanonical(out, v.MapIndex(key).Interface(), active); err != nil {
					return err
				}
			}
			out.WriteByte('}')
		case reflect.Array, reflect.Slice:
			out.WriteByte('[')
			for i := 0; i < v.Len(); i++ {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := writeCanonical(out, v.Index(i).Interface(), active); err != nil {
					return err
				}
			}
			out.WriteByte(']')
		default:
			return errCanonical
		}
	}
	return nil
}
