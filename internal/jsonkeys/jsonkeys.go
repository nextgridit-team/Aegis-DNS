// Package jsonkeys refuses a JSON document whose bytes repeat a key inside one object.
//
// encoding/json keeps the last value and silently drops the earlier one, so a document with a
// repeated key parses cleanly in Go, Python and jq alike: every reader that goes through a parser
// sees only half of it. RFC 8259 calls such an object ambiguous and OpenAPI validators reject it,
// so the bytes are checked rather than the decode trusted.
//
// The rule lives here, once, because three different readers need it: the api tests that compare
// docs/openapi.json and the public-contract fixtures with the router, the mcp tests that read the
// same shipped fixtures, and cmd/contractgen, which regenerates and checks the vocabulary pin.
// It cannot live in a _test.go file: contractgen needs it at run time, and a _test.go file cannot
// be imported from another package's test tree either.
package jsonkeys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// errUnexpectedEnd is the sentence encoding/json uses when its input stops early, so a caller
// that checks the bytes first and decodes afterwards reads one message either way.
var errUnexpectedEnd = errors.New("unexpected end of JSON input")

// Find returns the object path and key of the first key repeated inside one JSON object.
//
// path names the enclosing object by the keys that led to it ("/components/schemas"), or "" for
// the document root. An object reached through an array keeps the joining slash and carries no
// index: the object in `{"x":[{"k":1}]}` is named "/x/". ok is false when no object repeats a key.
// Keys are compared as decoded strings, so `{"\u0061":1,"a":2}` is one repeated name.
//
// err reports bytes a document cannot be: empty, truncated, malformed, or more than one value —
// the set json.Unmarshal refuses, so a caller that checks here before decoding does not get a
// clean duplicate verdict on bytes a decoder rejects anyway. The wording is json.Unmarshal's for
// a truncated document and its own for trailing data, which a token reader would otherwise never
// notice.
func Find(raw []byte) (path, key string, ok bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	// An object's tokens alternate key, value, key, value; wantKey carries that half-step so a
	// string is only read as a key at a key position. path names the object by the keys that
	// led to it, so a failure says which object repeated a key rather than which key preceded it.
	type frame struct {
		object  bool
		wantKey bool
		keys    map[string]bool
		path    string
		lastKey string
	}
	var stack []*frame
	var sawRoot bool
	push := func(f *frame) { stack = append(stack, f) }
	top := func() *frame {
		if len(stack) == 0 {
			return nil
		}
		return stack[len(stack)-1]
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			switch {
			case len(stack) != 0:
				return "", "", false, errUnexpectedEnd
			case !sawRoot:
				return "", "", false, errUnexpectedEnd
			}
			return "", "", false, nil
		}
		if err != nil {
			return "", "", false, err
		}
		if !sawRoot {
			sawRoot = true
		} else if len(stack) == 0 {
			// One document only: a second value after the first is trailing data, which
			// json.Unmarshal refuses and a token decoder would otherwise read silently.
			return "", "", false, fmt.Errorf("unexpected trailing data after the JSON document")
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				child := &frame{object: d == '{', wantKey: d == '{'}
				if p := top(); p != nil {
					child.path = p.path + "/" + p.lastKey
				}
				if child.object {
					child.keys = map[string]bool{}
				}
				push(child)
			case '}', ']':
				stack = stack[:len(stack)-1]
				if p := top(); p != nil && p.object {
					p.wantKey = true // the child was a value
				}
			}
			continue
		}
		cur := top()
		if cur == nil || !cur.object {
			continue
		}
		if !cur.wantKey {
			cur.wantKey = true // a value just finished
			continue
		}
		k, ok := tok.(string)
		if !ok {
			return "", "", false, fmt.Errorf("expected a key, got %v", tok)
		}
		if cur.keys[k] {
			return cur.path, k, true, nil
		}
		cur.keys[k] = true
		cur.lastKey = k
		cur.wantKey = false
	}
}

// Reject returns an error naming the first key repeated inside one JSON object, or nil when the
// document is unambiguous.
func Reject(raw []byte) error {
	path, key, dup, err := Find(raw)
	if err != nil {
		return err
	}
	if !dup {
		return nil
	}
	where := path
	if where == "" {
		where = "the document root"
	}
	return fmt.Errorf("key %q appears twice in the object at %s; a parser keeps only the last value", key, where)
}
