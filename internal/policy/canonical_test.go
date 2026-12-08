package policy

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func goldenRules() []Rule {
	sub := time.Date(2026, 12, 6, 11, 59, 59, 123456789, time.UTC)
	return []Rule{
		{ // wildcard, non-empty category, EMPTY feed_id, ZERO NotAfter, sub-second NotBefore
			ID:        "rule-<one>&",
			Pattern:   "*.blocked.test",
			Match:     MatchWildcard,
			Action:    ActionNXDomain,
			Category:  "malware",
			Source:    SourceFeed,
			PolicyID:  "policy-1",
			Priority:  10,
			NotBefore: sub,
		},
		{ // non-empty feed_id, non-zero NotAfter, manual source
			ID:       "rule-two",
			Pattern:  "exact.blocked.test",
			Match:    MatchExact,
			Action:   ActionAllow,
			Category: "allowlist",
			Source:   SourceManual,
			FeedID:   "feed-a",
			Priority: -3,
			NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		{ // temporary source, empty optional fields
			ID:      "rule-three",
			Pattern: "sub.blocked.test",
			Match:   MatchSubdomains,
			Action:  ActionNoData,
			Source:  SourceTemporary,
		},
	}
}

// TestCanonicalEncodingGoldenVector is M1 criterion 11 ("Encoding rules" §7(g)):
// one committed vector whose digest is an inline literal. The rule set deliberately
// carries a wildcard rule, a non-empty category, one empty and one non-empty
// feed_id, a zero NotAfter, a sub-second NotBefore, and an ID containing '<', '>'
// and '&' — so escaping, trimming, field-order or fractional-second drift each
// changes the digest.
func TestCanonicalEncodingGoldenVector(t *testing.T) {
	compiled, err := Compile(CompileSpec{Generation: 1, Compiler: "0.1.0", Rules: goldenRules()})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	got, err := canonicalSet(compiled.Rules)
	if err != nil {
		t.Fatalf("canonicalSet: %v", err)
	}

	if string(got) != wantCanonicalBytes {
		t.Fatalf("canonical bytes drifted.\n got: %s\nwant: %s", got, wantCanonicalBytes)
	}
	if compiled.ContentHash != Hash(wantCanonicalDigest) {
		t.Fatalf("ContentHash = %s, want %s", compiled.ContentHash, wantCanonicalDigest)
	}
	if recomputed, err := ContentHash(compiled.Rules); err != nil || recomputed != Hash(wantCanonicalDigest) {
		t.Fatalf("ContentHash() recompute = %v (%v), want %s", recomputed, err, wantCanonicalDigest)
	}

	// No HTML escaping: '<', '>' and '&' appear literally, and no \u003c/\u003e/\u0026
	// sequence exists anywhere in the bytes.
	for _, esc := range []string{`\u003c`, `\u003e`, `\u0026`, `\u002F`} {
		if strings.Contains(string(got), esc) {
			t.Fatalf("canonical bytes contain %s, so HTML escaping is on: %s", esc, got)
		}
	}
	if !strings.Contains(string(got), "<one>&") {
		t.Fatalf("canonical bytes do not carry the literal '<one>&': %s", got)
	}

	// The pinning matters: Go's default marshaller escapes those characters, so a
	// naive json.Marshal would hash different bytes and this test must notice.
	def, err := json.Marshal(compiled.Rules)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(def) == string(got) {
		t.Fatal("default json.Marshal produced the canonical bytes; the escaping assertion above proves nothing")
	}
	if !strings.Contains(string(def), `\u003c`) {
		t.Fatal("default json.Marshal did not escape '<'; the vector no longer distinguishes the two encoders")
	}

	// No trailing newline, compact, and a JSON array.
	if strings.HasSuffix(string(got), "\n") {
		t.Fatal("canonical encoding has a trailing newline")
	}
	if !strings.HasPrefix(string(got), `[{"id":`) {
		t.Fatalf("canonical encoding is not a compact array of rule objects: %.40s", got)
	}
	if strings.Contains(string(got), ": ") || strings.Contains(string(got), ", ") {
		t.Fatalf("canonical encoding has insignificant whitespace: %s", got)
	}
}

// The committed vector. Changing either literal is a change to "Encoding rules" §7
// and needs a contract version; a change to the rules that also changes these is a
// semantic change, not a formatting one.
const wantCanonicalBytes = `[{"id":"rule-two","pattern":"exact.blocked.test","match":"exact","action":"allow","category":"allowlist","source":"manual","feed_id":"feed-a","priority":-3,"not_before":"0001-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"},{"id":"rule-three","pattern":"sub.blocked.test","match":"subdomains","action":"nodata","source":"temporary","priority":0,"not_before":"0001-01-01T00:00:00Z","not_after":"0001-01-01T00:00:00Z"},{"id":"rule-<one>&","pattern":"*.blocked.test","match":"wildcard","action":"nxdomain","category":"malware","source":"feed","policy_id":"policy-1","priority":10,"not_before":"2026-12-06T11:59:59.123456789Z","not_after":"0001-01-01T00:00:00Z"}]`

const wantCanonicalDigest = "0723260c16cf9c31b65f877151a6cb9a892a4376756ed9ee37339ed167122806"

// TestContentHashDigestAndBytes is the invariant that made the streaming encoder safe to adopt
// (criterion 7, slice 6): the digest of a fixed rule set must not move, and the streaming digest
// must hash exactly the bytes canonicalSet writes.
//
// The expected value was produced by the buffering implementation BEFORE the change — it is a
// pinned regression value, not a value captured from the new code. If it ever fails, the encoding
// changed, and the fix is to restore the encoding rather than to update this constant.
func TestContentHashDigestAndBytes(t *testing.T) {
	at := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	rules := []Rule{
		{ID: "feed-aaaa", Pattern: "ads.example.com", Match: MatchExact, Action: ActionNXDomain, Source: SourceFeed, FeedID: "1", Category: "ads"},
		{ID: "feed-bbbb", Pattern: "example.net", Match: MatchSubdomains, Action: ActionNXDomain, Source: SourceFeed, FeedID: "1"},
		{ID: "feed-cccc", Pattern: "scoped.example.org", Match: MatchExact, Action: ActionAllow, Source: SourceManual, Clients: []string{"staff", "guest"}, Priority: 7},
		{ID: "feed-dddd", Pattern: "timed.example.org", Match: MatchExact, Action: ActionNoData, Source: SourceTemporary, NotBefore: at, NotAfter: at.Add(time.Hour)},
		{ID: "feed-eeee", Pattern: "ampersand<h&>.example", Match: MatchExact, Action: ActionNXDomain, Source: SourceFeed, FeedID: "22"},
	}
	want, err := ContentHash(rules)
	if err != nil {
		t.Fatalf("ContentHash: %v", err)
	}
	const pinned = Hash("da0a61a1d23a73342c1ab1d248b8eae5f72c44ca601be187ae8f769be82208a8")
	if want != pinned {
		t.Fatalf("content hash moved to %s, want the pinned %s: the canonical encoding changed", want, pinned)
	}

	// The streaming digest must hash the same bytes canonicalSet writes.
	body, err := canonicalSet(rules)
	if err != nil {
		t.Fatalf("canonicalSet: %v", err)
	}
	if got := HashFromDigest(sha256.Sum256(body)); got != want {
		t.Fatalf("streaming digest %s != digest of canonicalSet bytes %s", want, got)
	}

	// An empty set is "[]", and its digest is pinned too.
	empty, err := ContentHash(nil)
	if err != nil {
		t.Fatalf("ContentHash(nil): %v", err)
	}
	const pinnedEmpty = Hash("4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945")
	if empty != pinnedEmpty {
		t.Fatalf("empty-set hash moved to %s, want %s", empty, pinnedEmpty)
	}
}
