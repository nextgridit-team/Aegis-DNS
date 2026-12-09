package intelligence

import (
	"io"
	"os"
	"strings"
	"testing"
)

func drainAdapter(t *testing.T, a Adapter) []Entry {
	t.Helper()
	var out []Entry
	for {
		e, err := a.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		out = append(out, e)
	}
}

// TestAdblockShapeDecidesMatch: an anchored rule is a domain rule (subdomains), and a bare
// single-label name is not a domain, so it must not become a subdomain rule. Nothing in either
// case consults registrability.
func TestAdblockShapeDecidesMatch(t *testing.T) {
	a := NewAdblock(strings.NewReader("||exact.example.com^\nintranet\n"), testSource)
	entries := drainAdapter(t, a)
	if len(entries) != 2 {
		t.Fatalf("%d entries, want 2: %+v", len(entries), entries)
	}
	for _, e := range entries {
		if e.Pattern == "exact.example.com" && e.Match != MatchSubdomains {
			t.Fatalf("an anchored rule became %s", e.Match)
		}
	}
}

// TestFormatsKeepTheAccountingIdentity is D55 measured across every format this package reads:
// every name in the source becomes exactly one entry or contributes exactly one drop. The two
// new formats read the same fixtures their goldens do, so the counts cannot drift from the
// evidence.
func TestFormatsKeepTheAccountingIdentity(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		body  string
		names int
		open  func(io.Reader) Adapter
	}{
		{"hosts", "", "0.0.0.0 a.example.com\nb.example.com\n", 2, func(r io.Reader) Adapter { return NewHosts(r, testSource) }},
		{"adblock", "testdata/adblock.txt", "", 6, func(r io.Reader) Adapter { return NewAdblock(r, testSource) }},
		{"rpz", "testdata/rpz.zone", "", 5, func(r io.Reader) Adapter { return NewRPZ(r, testSource) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var in io.Reader
			if tc.path != "" {
				in = openFixture(t, tc.path)
			} else {
				in = strings.NewReader(tc.body)
			}
			a := tc.open(in)
			entries := drainAdapter(t, a)
			drops := a.Drops()
			if got := len(entries) + int(drops.Content()); got != tc.names {
				t.Fatalf("%s: %d entries + %d content drops = %d, source has %d names",
					tc.name, len(entries), drops.Content(), got, tc.names)
			}
			t.Logf("%s: %d entries + %d content drops = %d names", tc.name, len(entries), drops.Content(), tc.names)
		})
	}
}

// TestAdblockGolden is criterion 1's evidence standard for the adblock format (D67): the exact
// FeedEntry set per file — pattern, match, action, sink and source_serial — compared against a
// golden file, so a mapping change that keeps the entry count still fails.
func TestAdblockGolden(t *testing.T) {
	a := NewAdblock(openFixture(t, "testdata/adblock.txt"), testSource)
	got, want := renderEntries(t, drainAdapter(t, a)), readGolden(t, "testdata/adblock.golden")
	if got != want {
		t.Fatalf("adblock entries differ from the golden\n--- got ---\n%s--- want ---\n%s", got, want)
	}
	drops := a.Drops()
	if drops.At(DropException) != 1 || drops.At(DropElementRule) != 1 || drops.At(DropUnknownModifier) != 1 {
		t.Fatalf("drops = %s, want exception=1 element-rule=1 unknown-modifier=1", drops)
	}
	if mods := a.UnknownModifiers(); len(mods) != 1 || mods[0] != "weird-modifier" {
		t.Fatalf("unknown modifiers = %v, want the modifier named", mods)
	}
	t.Logf("adblock golden: %d entries, drops %s, modifiers %v", strings.Count(got, "\n"), drops, a.UnknownModifiers())
}

// TestRPZGolden is the same standard for RPZ, and the golden covers all six shapes the adapter
// claims: exact, wildcard/subdomains, a walled garden whose CNAME target survives as Sink after
// the action collapses, a local-data record collapsing the same way, a passthru refused as an
// exception, and zone furniture counted as comments rather than drops.
func TestRPZGolden(t *testing.T) {
	a := NewRPZ(openFixture(t, "testdata/rpz.zone"), testSource)
	got, want := renderEntries(t, drainAdapter(t, a)), readGolden(t, "testdata/rpz.golden")
	if got != want {
		t.Fatalf("rpz entries differ from the golden\n--- got ---\n%s--- want ---\n%s", got, want)
	}
	drops := a.Drops()
	if drops.At(DropComment) != 4 {
		t.Fatalf("comment drops = %d, want 4 (the ';' line and three furniture lines)", drops.At(DropComment))
	}
	if drops.At(DropException) != 1 {
		t.Fatalf("exception drops = %d, want 1 (rpz-passthru)", drops.At(DropException))
	}
	if a.Warnings().RedirectCollapsed != 2 {
		t.Fatalf("redirect collapsed = %d, want 2 — the lines the count points at are "+
			"walled.example.com and local.example.com", a.Warnings().RedirectCollapsed)
	}
	t.Logf("rpz golden: %d entries, drops %s, redirects collapsed %d",
		strings.Count(got, "\n"), drops, a.Warnings().RedirectCollapsed)
}

func openFixture(t *testing.T, path string) io.Reader {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func readGolden(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}
