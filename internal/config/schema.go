package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// walkValue validates a decoded document against the Config schema: unknown keys are
// rejected with their parent path, values are type-checked, and duration fields are
// required to be strings and rewritten to nanoseconds for the typed decode (D17(b)).
func walkValue(v reflect.Value, node any, path string) error {
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}

	switch v.Kind() {
	case reflect.Struct:
		m, ok := node.(map[string]any)
		if !ok {
			return newErr(fieldOrRoot(path), literal(node), "must be an object, not "+kindOf(node))
		}
		t := v.Type()
		index := make(map[string]int, t.NumField())
		for i := 0; i < t.NumField(); i++ {
			tag := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]
			if tag == "" || tag == "-" {
				continue
			}
			index[tag] = i
		}
		for key, child := range m {
			idx, known := index[key]
			childPath := joinPath(path, key)
			if !known {
				// Parent path plus the stray key: an operator typo is the common case,
				// and a transport reads Field to say which one to fix.
				// D19(a): Value is the offending token — here the stray key itself,
				// put through the same cap as every other token so a pasted 4 KB key
				// cannot become a 4 KB log line.
				return newErr(childPath, strconv.Quote(key), "unknown field")
			}
			if err := walkValue(v.Field(idx), child, childPath); err != nil {
				return err
			}
		}
		return nil

	case reflect.Slice:
		arr, ok := node.([]any)
		if !ok {
			return newErr(fieldOrRoot(path), literal(node), "must be an array, not "+kindOf(node))
		}
		elem := reflect.New(v.Type().Elem()).Elem()
		for i, child := range arr {
			if err := walkValue(elem, child, path+"["+strconv.Itoa(i)+"]"); err != nil {
				return err
			}
		}
		return nil

	case reflect.String:
		if _, ok := node.(string); !ok {
			return newErr(fieldOrRoot(path), literal(node), "must be a string, not "+kindOf(node))
		}

	case reflect.Bool:
		if _, ok := node.(bool); !ok {
			return newErr(fieldOrRoot(path), literal(node), "must be a boolean, not "+kindOf(node))
		}

	case reflect.Int, reflect.Int64, reflect.Uint16:
		// Durations arrive here already rewritten to nanoseconds by
		// normaliseDurations, so they can be int64 rather than float64.
		switch n := node.(type) {
		case float64:
			if n != float64(int64(n)) {
				return newErr(fieldOrRoot(path), fmt.Sprintf("%v", n), "must be an integer")
			}
		case int64, int, uint16:
			// already integral
		default:
			return newErr(fieldOrRoot(path), literal(node), "must be a number, not "+kindOf(node))
		}
	}
	return nil
}

// literal renders the offending value for a ValueError's Value field, so an operator
// sees what they wrote rather than its type.
func literal(node any) string {
	b, err := json.Marshal(node)
	if err != nil {
		return kindOf(node)
	}
	return string(b)
}

// maxToken is the byte cap on a reported token (D20(b)): Field and Value are each
// capped at 256 bytes of escaped rendering, and a truncated one ends with the marker
// "…(<n> bytes)" giving the full length. A bare ellipsis is never a value.
const maxToken = 256

// truncate caps a token at maxToken bytes with an explicit marker. The cut is backed
// to a rune boundary so a multi-byte character is never split into invalid UTF-8.
//
// Field is built from the raw key and Value from its quoted rendering, so the two
// markers legitimately differ for the same input.
func truncate(s string) string {
	// Stateless by design (D23): the cap is a length rule, never a sniff for an
	// existing marker. Operator text can imitate our marker, so inspection would let
	// attacker-shaped input opt out of the cap.
	if len(s) <= maxToken {
		return s
	}
	cut := maxToken
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s…(%d bytes)", s[:cut], len(s))
}

// kindOf names a JSON value's shape for a Reason clause.
func kindOf(node any) string {
	switch node.(type) {
	case string:
		return "a string"
	case float64:
		return "a number"
	case bool:
		return "a boolean"
	case []any:
		return "an array"
	case map[string]any:
		return "an object"
	case nil:
		return "null"
	}
	return "an unsupported value"
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func fieldOrRoot(path string) string {
	if path == "" {
		return "document"
	}
	return path
}
