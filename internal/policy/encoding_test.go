package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestEnumWireStrings pins "Encoding rules" §3: enums marshal their documented
// lowercase wire value, never their numeric value.
func TestEnumWireStrings(t *testing.T) {
	cases := []struct {
		name string
		val  any
		want string
	}{
		{"MatchExact", MatchExact, `"exact"`},
		{"MatchSubdomains", MatchSubdomains, `"subdomains"`},
		{"MatchWildcard", MatchWildcard, `"wildcard"`},
		{"ActionAllow", ActionAllow, `"allow"`},
		{"ActionNXDomain", ActionNXDomain, `"nxdomain"`},
		{"ActionNoData", ActionNoData, `"nodata"`},
		{"SourceManual", SourceManual, `"manual"`},
		{"SourceFeed", SourceFeed, `"feed"`},
		{"SourceTemporary", SourceTemporary, `"temporary"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.val)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(b) != tc.want {
				t.Fatalf("marshal = %s, want %s", b, tc.want)
			}
		})
	}
}

func TestEnumUnmarshalRoundTrip(t *testing.T) {
	var m MatchType
	if err := json.Unmarshal([]byte(`"subdomains"`), &m); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if m != MatchSubdomains {
		t.Fatalf("m = %v, want MatchSubdomains", m)
	}

	var a Action
	if err := json.Unmarshal([]byte(`"nodata"`), &a); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if a != ActionNoData {
		t.Fatalf("a = %v, want ActionNoData", a)
	}

	var s SourceKind
	if err := json.Unmarshal([]byte(`"temporary"`), &s); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if s != SourceTemporary {
		t.Fatalf("s = %v, want SourceTemporary", s)
	}
}

// TestEnumRejectsUnknownValues is the half that matters: an unrecognised wire
// value must be an error, not a zero value that silently means "allow".
func TestEnumRejectsUnknownValues(t *testing.T) {
	cases := []struct {
		name string
		into any
		in   string
	}{
		{"MatchType unknown", new(MatchType), `"regex"`},
		{"MatchType wrong case", new(MatchType), `"Exact"`},
		{"MatchType number", new(MatchType), `1`},
		{"Action unknown", new(Action), `"drop"`},
		{"SourceKind unknown", new(SourceKind), `"imported"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := json.Unmarshal([]byte(tc.in), tc.into)
			if err == nil {
				t.Fatalf("Unmarshal(%s) = nil error, want a typed error", tc.in)
			}
			var ve *ValueError
			if !errors.As(err, &ve) {
				t.Fatalf("error %T is not a *ValueError: %v", err, err)
			}
		})
	}
}

func TestEnumMarshalRejectsOutOfRangeValue(t *testing.T) {
	if _, err := MatchType(99).MarshalText(); err == nil {
		t.Fatal("MatchType(99).MarshalText() = nil error, want a typed error")
	}
	if _, err := Action(0).MarshalText(); err == nil {
		t.Fatal("Action(0).MarshalText() = nil error, want a typed error")
	}
	if _, err := SourceKind(0).MarshalText(); err == nil {
		t.Fatal("SourceKind(0).MarshalText() = nil error, want a typed error")
	}
}

// TestHashIsHexString pins "Encoding rules" §1: a digest is a 64-character
// lowercase hex string on the wire, never an array of 32 numbers.
func TestHashIsHexString(t *testing.T) {
	sum := sha256.Sum256([]byte("aegis"))
	want := hex.EncodeToString(sum[:])

	h := HashFromDigest(sum)
	if got := h.String(); got != want {
		t.Fatalf("NewHash = %q, want %q", got, want)
	}
	if !h.Valid() {
		t.Fatalf("NewHash produced an invalid hash: %q", h)
	}

	b, err := json.Marshal(h)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if wantJSON := `"` + want + `"`; string(b) != wantJSON {
		t.Fatalf("marshal = %s, want %s", b, wantJSON)
	}
	if strings.HasPrefix(string(b), "[") {
		t.Fatalf("hash marshalled as an array: %s", b)
	}

	var back Hash
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if back != h {
		t.Fatalf("round trip = %q, want %q", back, h)
	}
}

func TestHashValid(t *testing.T) {
	good := Hash(strings.Repeat("ab", 32))
	if !good.Valid() {
		t.Fatal("64 hex characters reported invalid")
	}
	bad := map[string]Hash{
		"empty":       "",
		"too short":   Hash(strings.Repeat("a", 63)),
		"too long":    Hash(strings.Repeat("a", 65)),
		"uppercase":   Hash(strings.Repeat("AB", 32)),
		"non-hex":     Hash(strings.Repeat("zz", 32)),
		"trailing NL": Hash(strings.Repeat("ab", 31) + "a\n"),
	}
	for name, h := range bad {
		if h.Valid() {
			t.Errorf("%s: Valid() = true, want false (%q)", name, h)
		}
		if _, err := json.Marshal(h); err == nil {
			t.Errorf("%s: Marshal = nil error, want a typed error", name)
		}
	}
}

func TestHashUnmarshalRejectsNonString(t *testing.T) {
	var h Hash
	if err := json.Unmarshal([]byte(`["a"]`), &h); err == nil {
		t.Fatal("Unmarshal of an array = nil error, want a typed error")
	}
}

// TestNewHashValidates pins the v1.0.2 trust-boundary constructor: NewHash parses
// text, HashFromDigest encodes a computed digest, and neither accepts a bad value
// silently.
func TestNewHashValidates(t *testing.T) {
	good := strings.Repeat("ab", 32)
	h, err := NewHash(good)
	if err != nil {
		t.Fatalf("NewHash(%q): %v", good, err)
	}
	if h != Hash(good) {
		t.Fatalf("NewHash = %q, want %q", h, good)
	}

	for name, in := range map[string]string{
		"empty":     "",
		"short":     strings.Repeat("a", 63),
		"long":      strings.Repeat("a", 65),
		"uppercase": strings.Repeat("AB", 32),
		"non-hex":   strings.Repeat("zz", 32),
	} {
		if _, err := NewHash(in); err == nil {
			t.Errorf("%s: NewHash accepted %q", name, in)
			continue
		} else {
			var ve *ValueError
			if !errors.As(err, &ve) {
				t.Errorf("%s: error %T is not a *ValueError", name, err)
			} else if ve.Field != "Hash" {
				t.Errorf("%s: Field = %q, want Hash", name, ve.Field)
			}
		}
	}
}

// TestValueErrorForm pins the contract's fixed Error() spelling: an agent parses this string, so a
// spelling that drifts in one place and not another is a client that stops matching.
func TestValueErrorForm(t *testing.T) {
	err := &ValueError{Field: "Hash", Value: `"abc"`, Reason: "must be 64 lowercase hex characters"}
	want := `policy: invalid Hash "abc": must be 64 lowercase hex characters`
	if got := err.Error(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

// TestRuleJSONShape checks that a rule on the wire carries wire values, so a
// transport can never receive a numeric match or action.
func TestRuleJSONShape(t *testing.T) {
	sum := sha256.Sum256([]byte("rules"))
	r := Rule{
		ID:      "r-1",
		Pattern: "example.test",
		Match:   MatchExact,
		Action:  ActionNXDomain,
		Source:  SourceFeed,
	}

	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	s := string(b)
	for _, want := range []string{`"match":"exact"`, `"action":"nxdomain"`, `"source":"feed"`} {
		if !strings.Contains(s, want) {
			t.Errorf("rule JSON missing %s: %s", want, s)
		}
	}
	if strings.Contains(s, `"match":1`) || strings.Contains(s, `"action":2`) {
		t.Errorf("rule JSON carries numeric enums: %s", s)
	}

	set := CompiledSet{Generation: 1, Compiler: "0.1.0", Rules: []Rule{r}, ContentHash: HashFromDigest(sum)}
	b, err = json.Marshal(set)
	if err != nil {
		t.Fatalf("Marshal set: %v", err)
	}
	if !strings.Contains(string(b), `"content_hash":"`+hex.EncodeToString(sum[:])+`"`) {
		t.Errorf("content_hash is not a hex string: %s", b)
	}
}
