package intelligence

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// testSource is the provenance every fixture entry carries, so a golden file proves the
// serial is plumbed through rather than assumed.
var testSource = Source{ID: "fixture", Serial: "etag-77"}

// renderEntries is the golden form: one tab-separated line per entry, so a diff points at
// the field that moved.
func renderEntries(t *testing.T, es []Entry) string {
	t.Helper()
	var b strings.Builder
	for _, e := range es {
		// An absent sink prints as "-" so a deliberately empty field and one that was
		// accidentally dropped render differently: without it, losing a sink produces a pass in
		// every golden whose entries never had one.
		sink := e.Sink
		if sink == "" {
			sink = "-"
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%d\n",
			e.Pattern, e.Match, e.Action, sink, e.Serial, e.Line)
	}
	return b.String()
}

func drainHosts(t *testing.T, path string, src Source) ([]Entry, Drops) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	a := NewHosts(f, src)
	var got []Entry
	for {
		e, err := a.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("%s: Next: %v", path, err)
		}
		got = append(got, e)
	}
	if err := a.Err(); err != nil {
		t.Fatalf("%s: Err after EOF: %v", path, err)
	}
	return got, a.Drops()
}

// TestHostsGolden is criterion 1 for this adapter: the entry sequence for each fixture
// matches a byte-comparable golden file, and the drop counts are printed so the numbers
// are in the record rather than in this test's memory.
func TestHostsGolden(t *testing.T) {
	for _, fx := range []struct{ in, golden string }{
		{"stevenblack-head.hosts", "stevenblack-head.golden"},
		{"bare-domains.txt", "bare-domains.golden"},
		{"psl.hosts", "psl.golden"},
		{"drops.hosts", "drops.golden"},
		{"crlf.hosts", "crlf.golden"},
		{"empty.hosts", "empty.golden"},
	} {
		t.Run(fx.in, func(t *testing.T) {
			got, drops := drainHosts(t, "testdata/"+fx.in, testSource)
			want, err := os.ReadFile("testdata/" + fx.golden)
			if err != nil {
				t.Fatalf("read golden: %v", err)
			}
			rendered := renderEntries(t, got)
			t.Logf("%s: entries=%d drops: %s", fx.in, len(got), drops)
			if rendered != string(want) {
				t.Fatalf("entry sequence differs from %s\n--- got ---\n%s--- want ---\n%s",
					fx.golden, rendered, want)
			}
		})
	}
}

// TestHostsExactIsNeverWidened is criterion 2's failure mode: an entry that named a sink
// is a host block, and turning it into a subdomain block would block more of the internet
// than the source asked for.
func TestHostsExactIsNeverWidened(t *testing.T) {
	for _, path := range []string{
		"testdata/stevenblack-head.hosts",
		"testdata/crlf.hosts",
		"testdata/drops.hosts",
		"testdata/psl.hosts",
	} {
		entries, _ := drainHosts(t, path, testSource)
		for _, e := range entries {
			if e.Sink == "" {
				t.Fatalf("%s: %q has no sink and is not a domain entry", path, e.Pattern)
			}
			if e.Match != MatchExact {
				t.Fatalf("%s: %q named sink %s but its match is %s — an exact host block was widened",
					path, e.Pattern, e.Sink, e.Match)
			}
		}
	}
}

// TestHostsBareLineYieldsSubdomains is the other half of criterion 2: a line with no sink
// is a domain entry, and a domain entry covers its subdomains.
func TestHostsBareLineYieldsSubdomains(t *testing.T) {
	entries, drops := drainHosts(t, "testdata/bare-domains.txt", testSource)
	if len(entries) != 4 {
		t.Fatalf("got %d entries from the bare-domain fixture, want 4 (drops: %s)", len(entries), drops)
	}
	for _, e := range entries {
		if e.Match != MatchSubdomains {
			t.Fatalf("%q: match %s, want subdomains for a bare domain entry", e.Pattern, e.Match)
		}
		if e.Sink != "" {
			t.Fatalf("%q: sink %q, want empty for a bare domain entry", e.Pattern, e.Sink)
		}
	}
}

// TestHostsDropsAreCounted is criterion 3's reason histogram: each refusal class lands under
// its own reason with its own count. Its total assertion is a local sanity check, not the
// authority — TestHostsEveryNameIsAccounted owns the identity, because it counts units in the
// source text instead of trusting the adapter. Keep both: this one would not catch a name
// being dropped under the right reason, and that one does not check the breakdown.
func TestHostsDropsAreCounted(t *testing.T) {
	entries, drops := drainHosts(t, "testdata/drops.hosts", testSource)

	want := map[DropReason]uint64{
		DropComment:      1, // "# a comment line"
		DropBlank:        1, // the blank line
		DropIPLiteral:    2, // 127.0.0.1 and 2001:db8::1 used as names
		DropPathOrPort:   2, // /ads/banner.js, example.com:8080
		DropPublicSuffix: 2, // co.uk, com
		DropSelfEntry:    1, // localhost
		DropMalformed:    3, // bad..example.com, example^bad.com, a sink with no name
	}
	for reason, n := range want {
		if got := drops.At(reason); got != n {
			t.Errorf("%s drops = %d, want %d", reason, got, n)
		}
	}
	if got, w := drops.Total(), uint64(12); got != w {
		t.Fatalf("total drops = %d, want %d", got, w)
	}
	if len(entries) != 1 || entries[0].Pattern != "ok.example.com" {
		t.Fatalf("entries = %v, want exactly ok.example.com", entries)
	}
	// Accounting: thirteen source lines = twelve dropped names/lines + the one that yielded
	// an entry.
	lines := countLines(t, "testdata/drops.hosts")
	if uint64(lines) != drops.Total()+1 {
		t.Fatalf("%d source lines but %d drops + 1 entry line: a line was skipped silently",
			lines, drops.Total())
	}
	t.Logf("drops.hosts: %d drops %s, %d entries, %d source lines", drops.Total(), drops, len(entries), lines)
}

// TestHostsPublicSuffixDropRequiresICANN checks the boundary of the PSL rule: an ICANN
// suffix is dropped, a private-section one (blogspot.com) is a legitimate block.
func TestHostsPublicSuffixDropRequiresICANN(t *testing.T) {
	entries, drops := drainHosts(t, "testdata/psl.hosts", testSource)
	if got := drops.At(DropPublicSuffix); got != 2 {
		t.Fatalf("public-suffix drops = %d, want 2 (com, co.uk)", got)
	}
	var patterns []string
	for _, e := range entries {
		patterns = append(patterns, e.Pattern)
	}
	if strings.Join(patterns, ",") != "example.com,blogspot.com" {
		t.Fatalf("entries = %v, want example.com and blogspot.com (a private-section suffix is blockable)",
			patterns)
	}
}

// TestHostsStreams is the property the million-entry target depends on: the adapter hands
// out the first entry without having read the whole source.
func TestHostsStreams(t *testing.T) {
	var big strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&big, "0.0.0.0 n%d.example.com\n", i)
	}
	body := big.String()
	cr := &countingReader{r: strings.NewReader(body)}

	a := NewHosts(cr, testSource)
	first, err := a.Next()
	if err != nil {
		t.Fatalf("first Next: %v", err)
	}
	if first.Pattern != "n0.example.com" {
		t.Fatalf("first entry = %q", first.Pattern)
	}
	if cr.n > 64<<10 {
		t.Fatalf("the adapter read %d bytes to yield one entry of a %d-byte source: it is not streaming",
			cr.n, len(body))
	}
	t.Logf("streaming: %d bytes read to yield the first entry of a %d-byte source", cr.n, len(body))
}

// TestHostsZeroByteFile is the fixture criterion 4 names: an empty body is a valid,
// empty source at this layer. Whether a 0-byte *fetch* is an error belongs to the fetcher,
// which must keep the previous entries.
func TestHostsZeroByteFile(t *testing.T) {
	entries, drops := drainHosts(t, "testdata/empty.hosts", testSource)
	if len(entries) != 0 || drops.Total() != 0 {
		t.Fatalf("empty source yielded %d entries and %d drops, want none of either", len(entries), drops.Total())
	}
}

// TestHostsCRLFMatchesLF pins that a Windows file is the same entries as a Unix one.
func TestHostsCRLFMatchesLF(t *testing.T) {
	crlf, _ := drainHosts(t, "testdata/crlf.hosts", testSource)
	if len(crlf) != 2 {
		t.Fatalf("CRLF fixture yielded %d entries, want 2", len(crlf))
	}
	for _, e := range crlf {
		if strings.ContainsAny(e.Pattern, "\r\n") || strings.ContainsAny(e.Sink, "\r") {
			t.Fatalf("%q carries a carriage return: %+v", e.Pattern, e)
		}
	}
}

// TestHostsReadErrorIsNotADrop keeps a truncated fetch separate from a refused line: the
// error surfaces, and it is not counted as a drop that looks deliberate.
func TestHostsReadErrorIsNotADrop(t *testing.T) {
	a := NewHosts(&failingReader{}, testSource)
	for {
		_, err := a.Next()
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) {
			t.Fatal("a read failure came back as io.EOF")
		}
		if !strings.Contains(err.Error(), "mid-stream") {
			t.Fatalf("error = %v, want the reader's error", err)
		}
		break
	}
	if got := a.Drops().Total(); got != 0 {
		t.Fatalf("a read failure was counted as %d drops", got)
	}
	if a.Err() == nil {
		t.Fatal("Err() is nil after a read failure")
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

type failingReader struct{}

func (f *failingReader) Read([]byte) (int, error) {
	return 0, errors.New("source failed mid-stream")
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Count(string(b), "\n")
}

// TestHostsEveryNameIsAccounted is D55: the identity is per NAME, not per line. Every name
// token either becomes an entry or contributes exactly one drop, and a line may contribute
// several of either — so the claim is measured on a fixture that contains the counterexample
// rather than asserted in a comment.
func TestHostsEveryNameIsAccounted(t *testing.T) {
	for _, path := range []string{
		"testdata/stevenblack-head.hosts",
		"testdata/bare-domains.txt",
		"testdata/psl.hosts",
		"testdata/drops.hosts",
		"testdata/crlf.hosts",
		"testdata/empty.hosts",
	} {
		entries, drops := drainHosts(t, path, testSource)
		// A unit is one name token, or one line that carries a sink but no name: each
		// becomes exactly one entry or exactly one drop.
		names, sinkOnly := nameUnits(t, path)
		nameDrops := drops.Content()
		if uint64(len(entries))+nameDrops != uint64(names+sinkOnly) {
			t.Fatalf("%s: %d entries + %d name drops = %d, but the source has %d names and %d sink-only lines: a unit was lost",
				path, len(entries), nameDrops, uint64(len(entries))+nameDrops, names, sinkOnly)
		}
		if got, want := drops.At(DropComment)+drops.At(DropBlank), emptyLines(t, path); got != want {
			t.Fatalf("%s: %d empty drops for %d blank or comment-only lines", path, got, want)
		}
		t.Logf("%s: %d names + %d sink-only lines = %d entries + %d drops; %d comment/blank lines",
			path, names, sinkOnly, len(entries), nameDrops, drops.At(DropComment)+drops.At(DropBlank))
	}

	// The counterexample itself: one line, two names, two entries, one Line number.
	entries, _ := drainHosts(t, "testdata/stevenblack-head.hosts", testSource)
	onLine := 0
	for _, e := range entries {
		if e.Line == 13 {
			onLine++
		}
	}
	if onLine != 2 {
		t.Fatalf("line 13 yields %d entries, want 2 (a two-name hosts line)", onLine)
	}
}

// nameUnits counts, directly from the fixture, the name fields on each line and the lines
// that carry a sink and no name. This is a SECOND PARSER OF THE SAME FORMAT, on purpose: it
// exists to be independent of the adapter, which is what makes the count evidence rather than
// a restatement. If the format changes, both must move — and the failure looks like a lost
// unit, not like a test bug, so check this parser first when the identity test fails.
func nameUnits(t *testing.T, path string) (names, sinkOnly int) {
	t.Helper()
	total := 0
	for _, line := range fixtureLines(t, path) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if _, err := netip.ParseAddr(fields[0]); err == nil {
			fields = fields[1:]
			if len(fields) == 0 {
				sinkOnly++
				continue
			}
		}
		total += len(fields)
	}
	return total, sinkOnly
}

// emptyLines counts blank and comment-only lines, the lines that contribute DropEmpty
// without contributing a name.
func emptyLines(t *testing.T, path string) uint64 {
	t.Helper()
	var n uint64
	for _, line := range fixtureLines(t, path) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if strings.TrimSpace(line) == "" {
			n++
		}
	}
	return n
}

func fixtureLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	body := strings.TrimSuffix(string(b), "\n")
	if body == "" {
		return nil
	}
	return strings.Split(body, "\n")
}
