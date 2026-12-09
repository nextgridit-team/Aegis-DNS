package jsonkeys

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRejectNamesTheRepeatedKey: the rule exists because a decoder silently keeps the last copy,
// so the test proves both halves - an unambiguous document passes, and a repeated key (at the root
// or nested) is refused with the object path and the key named.
func TestRejectNamesTheRepeatedKey(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		ok   bool
		path string
		key  string
	}{
		{"clean", `{"a":1,"b":{"c":2}}`, true, "", ""},
		{"root", `{"a":1,"a":2}`, false, "", "a"},
		{"nested", `{"paths":{"/x":{"get":{}}},"paths":{}}`, false, "", "paths"},
		{"inner", `{"components":{"schemas":{},"schemas":{}}}`, false, "/components", "schemas"},
		{"array-of-objects", `{"x":[{"k":1,"k":2}]}`, false, "/x/", "k"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path, key, dup, err := Find([]byte(c.raw))
			if err != nil {
				t.Fatalf("Find: %v", err)
			}
			if dup == c.ok {
				t.Fatalf("Find dup = %v, want %v (path %q key %q)", dup, !c.ok, path, key)
			}
			if !c.ok {
				if key != c.key {
					t.Fatalf("key = %q, want %q", key, c.key)
				}
				if path != c.path {
					t.Fatalf("path = %q, want %q", path, c.path)
				}
				err := Reject([]byte(c.raw))
				if err == nil {
					t.Fatal("Reject accepted a repeated key")
				}
				where := c.path
				if where == "" {
					where = "the document root"
				}
				for _, want := range []string{`"` + c.key + `"`, "appears twice", where} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("Reject %q does not name %q", err.Error(), want)
					}
				}
			}
		})
	}
}

// TestRejectReportsMalformedJSON: a document that does not tokenise is an error, not a pass.
func TestRejectReportsMalformedJSON(t *testing.T) {
	if err := Reject([]byte(`{"a":1,}`)); err == nil {
		t.Fatal("Reject accepted a document with a trailing comma")
	}
}

// TestRejectRefusesWhatADecoderRefuses: a token decoder reads a truncated document, an empty
// document and a second value after the first without complaint, so a duplicate-key check that
// leaned on it would pass bytes json.Unmarshal then rejects. The check reports them itself.
func TestRejectRefusesWhatADecoderRefuses(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"truncated object", `{"a":{"b":1}`, "unexpected end of JSON input"},
		{"truncated key", `{"a":`, "unexpected end of JSON input"},
		{"empty", ``, "unexpected end of JSON input"},
		{"whitespace only", " \n	 ", "unexpected end of JSON input"},
		{"second document", `{"a":1} {"b":1,"b":2}`, "unexpected trailing data after the JSON document"},
		{"second scalar", `{"a":1} 7`, "unexpected trailing data after the JSON document"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Reject([]byte(c.raw))
			if err == nil {
				t.Fatalf("Reject accepted %q", c.raw)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Reject(%q) = %q, want it to contain %q", c.raw, err.Error(), c.want)
			}
			// The verdict must agree with the decoder a caller uses next.
			var v any
			if jsonErr := json.Unmarshal([]byte(c.raw), &v); jsonErr == nil {
				t.Fatalf("json.Unmarshal accepted %q, so the check and the decoder disagree", c.raw)
			}
		})
	}
}
