package intelligence

import (
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
)

// The tests here pin the two halves of the strict grammar: a line the dialect cannot read
// refuses the whole document with the line number and a bounded quote of what it read, and every
// shape the dialects do accept still parses. Neither half is useful alone — a grammar strict
// enough to reject an error page is trivial if it also rejects legitimate feeds, and a grammar
// that accepts every fixture proves nothing about a page of prose.

func drainAll(t *testing.T, a Adapter) ([]Entry, error) {
	t.Helper()
	var out []Entry
	for {
		e, err := a.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, e)
	}
}

// TestDialectsRefuseProse: the four bodies that used to become rules, plus a JSON error object
// and a bare error sentence, must each refuse the document and name the line.
func TestDialectsRefuseProse(t *testing.T) {
	bodies := []string{
		"502 Bad Gateway\n",
		"429 Too Many Requests\n",
		"Service Unavailable\n",
		"Error: upstream request timed out\n",
		`{"error":"502 Bad Gateway"}` + "\n",
		"<html><body>502</body></html>\n",
	}
	dialects := []struct {
		name string
		open func(io.Reader) Adapter
	}{
		{"hosts", func(r io.Reader) Adapter { return NewHosts(r, testSource) }},
		{"adblock", func(r io.Reader) Adapter { return NewAdblock(r, testSource) }},
		{"rpz", func(r io.Reader) Adapter { return NewRPZ(r, testSource) }},
	}
	for _, d := range dialects {
		for _, body := range bodies {
			t.Run(d.name+"/"+strings.TrimSpace(body), func(t *testing.T) {
				_, err := drainAll(t, d.open(strings.NewReader(body)))
				if err == nil {
					t.Fatalf("%s parsed %q into entries; prose is not a rule", d.name, body)
				}
				if !errors.Is(err, ErrUnparsable) {
					t.Fatalf("error = %v, want it to wrap ErrUnparsable", err)
				}
				msg := err.Error()
				if !strings.Contains(msg, "line 1") {
					t.Fatalf("error = %q, want the line number", msg)
				}
				if quoted := strconv.Quote(strings.SplitN(body, "\n", 2)[0]); !strings.Contains(msg, quoted) {
					t.Fatalf("error = %q, want it to quote %s", msg, quoted)
				}
			})
		}
	}
}

// TestHostsGrammarAcceptsItsShapes lists every hosts line the adapter may produce an entry from,
// so the strictness above cannot be tightened into a feed nobody can publish.
func TestHostsGrammarAcceptsItsShapes(t *testing.T) {
	body := strings.Join([]string{
		"# a comment",
		"",
		"0.0.0.0 sink.example.com",
		"0.0.0.0 two.example.com three.example.com",
		"127.0.0.1 four.example.com # trailing note",
		"::1 six.example.com",
		"bare.example.com",
		"  indented.example.com  ",
		"0.0.0.0 e.example.com\tf.example.com",
	}, "\n") + "\n"
	entries, err := drainAll(t, NewHosts(strings.NewReader(body), testSource))
	if err != nil {
		t.Fatalf("a legitimate hosts document was refused: %v", err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Pattern] = true
	}
	for _, want := range []string{
		"sink.example.com", "two.example.com", "three.example.com", "four.example.com",
		"six.example.com", "bare.example.com", "indented.example.com", "e.example.com", "f.example.com",
	} {
		if !got[want] {
			t.Errorf("%s was not imported from a legitimate line; entries = %v", want, got)
		}
	}
}

// TestAdblockGrammarAcceptsItsShapes is the same list for the adblock subset, including the list
// header, a rule with modifiers, an exception, an element rule and a bare name.
func TestAdblockGrammarAcceptsItsShapes(t *testing.T) {
	body := strings.Join([]string{
		"[Adblock Plus 2.0]",
		"! a comment",
		"# a hosts-style comment",
		"||anchored.example.com^",
		"||modified.example.com^$third-party",
		"||spaced.example.com^ $third-party",
		"@@||exception.example.org^",
		"element.example.net##.ad",
		"bare.example.com",
		"||pathed.example.com/path",
		"||odd.example.com^$weird-modifier",
	}, "\n") + "\n"
	a := NewAdblock(strings.NewReader(body), testSource)
	entries, err := drainAll(t, a)
	if err != nil {
		t.Fatalf("a legitimate adblock document was refused: %v", err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Pattern] = true
	}
	for _, want := range []string{"anchored.example.com", "modified.example.com", "spaced.example.com", "bare.example.com"} {
		if !got[want] {
			t.Errorf("%s was not imported from a legitimate rule; entries = %v", want, got)
		}
	}
}

// TestRPZGrammarAcceptsItsShapes covers the owner forms, the optional TTL and class, every target
// form the adapter can act on, and the zone header — including a multi-line SOA.
func TestRPZGrammarAcceptsItsShapes(t *testing.T) {
	body := strings.Join([]string{
		"; a comment",
		"$TTL 3600",
		"@ IN SOA ns.example. hostmaster.example. (",
		"  1 ; serial",
		"  3600 600 86400 300 )",
		"@ IN NS ns.example.",
		"blocked.example.com CNAME .",
		"ttl.example.com 3600 CNAME .",
		"class.example.com 3600 IN CNAME .",
		"*.wild.example.com CNAME .",
		"walled.example.com CNAME walled.example.net.",
		"passthru.example.com CNAME rpz-passthru.",
		"annotated.example.com CNAME . ; trailing note",
	}, "\n") + "\n"
	a := NewRPZ(strings.NewReader(body), testSource)
	entries, err := drainAll(t, a)
	if err != nil {
		t.Fatalf("a legitimate RPZ document was refused: %v", err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Pattern] = true
	}
	for _, want := range []string{
		"blocked.example.com", "ttl.example.com", "class.example.com", "wild.example.com",
		"walled.example.com", "annotated.example.com",
	} {
		if !got[want] {
			t.Errorf("%s was not imported from a legitimate record; entries = %v", want, got)
		}
	}
	if got["passthru.example.com"] {
		t.Error("an rpz-passthru record became a block: the evaluator has no allow rules to honour it with")
	}
}

// TestRPZLocalDataIsAWalledGarden: at a policy owner, an A, AAAA, MX or TXT record is the
// local-data form of a walled garden — the answer the zone asks this name to resolve to. This
// build cannot serve that answer, so the owner becomes a block and the record's data is kept as
// the sink, exactly as a CNAME to a non-root target is handled: same action, same counter, same
// warning. None of these records is zone furniture and none of them refuses the document.
func TestRPZLocalDataIsAWalledGarden(t *testing.T) {
	cases := []struct {
		line    string
		pattern string
		match   Match
		sink    string
	}{
		{"bad.domain.com A 10.0.0.1", "bad.domain.com", MatchExact, "10.0.0.1"},
		{"v6.domain.com AAAA 2001:db8::1", "v6.domain.com", MatchExact, "2001:db8::1"},
		{"mx.domain.com MX 0 wgmail.example.", "mx.domain.com", MatchExact, "0 wgmail.example."},
		{`txt.domain.com TXT "v=spf1 -all"`, "txt.domain.com", MatchExact, `"v=spf1 -all"`},
		{"ttl.domain.com 300 IN A 10.0.0.2", "ttl.domain.com", MatchExact, "10.0.0.2"},
		{"*.wild.domain.com A 10.0.0.3", "wild.domain.com", MatchSubdomains, "10.0.0.3"},
	}
	for _, tc := range cases {
		t.Run(tc.line, func(t *testing.T) {
			a := NewRPZ(strings.NewReader(tc.line+"\n"), testSource)
			entries, err := drainAll(t, a)
			if err != nil {
				t.Fatalf("a local-data record refused the document: %v", err)
			}
			if len(entries) != 1 {
				t.Fatalf("entries = %+v, want one block for the record's owner", entries)
			}
			e := entries[0]
			if e.Pattern != tc.pattern || e.Match != tc.match {
				t.Fatalf("entry = %+v, want %s (%s)", e, tc.pattern, tc.match)
			}
			if e.Action != ActionNXDomain {
				t.Fatalf("action = %s, want nxdomain: this build cannot serve the local-data answer", e.Action)
			}
			if e.Sink != tc.sink {
				t.Fatalf("sink = %q, want %q: the record's data is the provenance of the collapse", e.Sink, tc.sink)
			}
			if n := a.Drops().Content(); n != 0 {
				t.Fatalf("content drops = %d, want 0: a local-data record is a rule, not a refused line", n)
			}
			if n := a.Warnings().RedirectCollapsed; n != 1 {
				t.Fatalf("redirect collapsed = %d, want 1: the answer is simplified and the operator must see it", n)
			}
		})
	}
}

// TestRPZMixedDocumentKeepsBothRules: the document that broke a working feed is the mixed one —
// CNAME rules plus a single local-data line. It must sync as a whole, keeping every rule and
// counting the one collapse that the local-data line adds to the one the walled CNAME carries.
func TestRPZMixedDocumentKeepsBothRules(t *testing.T) {
	body := "blocked.example.com CNAME .\n" +
		"walled.example.com CNAME walled.example.net.\n" +
		"bad.domain.com A 10.0.0.1\n"
	a := NewRPZ(strings.NewReader(body), testSource)
	entries, err := drainAll(t, a)
	if err != nil {
		t.Fatalf("a mixed CNAME and local-data document was refused: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %+v, want three: two CNAME rules and the local-data rule", entries)
	}
	got := map[string]Entry{}
	for _, e := range entries {
		got[e.Pattern] = e
	}
	if e, ok := got["blocked.example.com"]; !ok || e.Sink != "" {
		t.Fatalf("the CNAME . block is missing or carries a sink: %+v", e)
	}
	if e, ok := got["walled.example.com"]; !ok || e.Sink != "walled.example.net" {
		t.Fatalf("the walled CNAME rule is missing or lost its sink: %+v", e)
	}
	if e, ok := got["bad.domain.com"]; !ok || e.Sink != "10.0.0.1" {
		t.Fatalf("the local-data rule is missing or lost its data: %+v", e)
	}
	if n := a.Warnings().RedirectCollapsed; n != 2 {
		t.Fatalf("redirect collapsed = %d, want 2: the walled CNAME and the local-data record", n)
	}
}

// TestRPZUnreadableRecordTypeRefuses keeps the edge of the widened grammar: CNAME and the four
// local-data types are the records this dialect reads. Any other type is not one, so the line
// is a shape it cannot read and the whole document is refused — the widening must not turn the
// adapter into one that takes any word in the type position.
func TestRPZUnreadableRecordTypeRefuses(t *testing.T) {
	for _, line := range []string{
		"ptr.example.com PTR host.example.com",
		"srv.example.com SRV 0 5 443 host.example.com",
		"soa-like.example.com 300 IN NAPTR 1 1 u E2U+sip x",
	} {
		t.Run(line, func(t *testing.T) {
			_, err := drainAll(t, NewRPZ(strings.NewReader(line+"\n"), testSource))
			if err == nil {
				t.Fatalf("%q was read: a record type this dialect does not know must refuse the document", line)
			}
			if !errors.Is(err, ErrUnparsable) || !strings.Contains(err.Error(), "line 1") {
				t.Fatalf("error = %v, want an unparsable-line refusal naming line 1", err)
			}
		})
	}
}

// TestRPZHeaderIsFurniture keeps the other side of that rule: the records that say what the zone
// is are read as notes, so a header-only document is a names-free, comment-bearing body that may
// clear an RPZ feed.
func TestRPZHeaderIsFurniture(t *testing.T) {
	body := "$TTL 300\n@ 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300\n@ IN NS ns.example.\nhdr.example. 300 IN NS ns.example.\n"
	a := NewRPZ(strings.NewReader(body), testSource)
	entries, err := drainAll(t, a)
	if err != nil {
		t.Fatalf("a header-only RPZ document was refused: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
	if a.Drops().At(DropComment) != 4 {
		t.Fatalf("comment drops = %d, want 4: the header is a note, not a refusal", a.Drops().At(DropComment))
	}
}

// TestLeadingBOMIsSkipped pins the dialect behaviour for the one byte a publisher's editor can
// put in front of a valid document: a UTF-8 BOM on line 1 is stepped over and the list parses.
// The other half — a BOM anywhere after the first line — is
// TestMidDocumentBOMRefusesTheDocument. Without the skip a valid hosts list refuses whole
// ("line 1 … is not a sink address"), which freezes a feed on its last good copy while the
// source is healthy.
func TestLeadingBOMIsSkipped(t *testing.T) {
	const bom = "\ufeff"
	cases := []struct {
		name    string
		open    func(io.Reader) Adapter
		body    string
		pattern string
	}{
		{"hosts", func(r io.Reader) Adapter { return NewHosts(r, testSource) },
			bom + "0.0.0.0 bom.example.com\n", "bom.example.com"},
		{"adblock", func(r io.Reader) Adapter { return NewAdblock(r, testSource) },
			bom + "||bom.example.com^\n", "bom.example.com"},
		{"rpz", func(r io.Reader) Adapter { return NewRPZ(r, testSource) },
			bom + "bom.example.com CNAME .\n", "bom.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := drainAll(t, tc.open(strings.NewReader(tc.body)))
			if err != nil {
				t.Fatalf("a document whose first line starts with a BOM was refused: %v", err)
			}
			if len(entries) != 1 || entries[0].Pattern != tc.pattern {
				t.Fatalf("entries = %+v, want exactly %q", entries, tc.pattern)
			}
		})
	}

	// The mid-document cases live in TestMidDocumentBOMRefusesTheDocument: a test that only
	// proves the leading skip would stay green if the mid-document rule were deleted, and a
	// test that asserts a refusal another guard already produces proves nothing about this one.
}

// TestMidDocumentBOMRefusesTheDocument pins the other half of the BOM rule, and it is written
// so that deleting the rule turns it red. Each body's second line is one the dialect would
// otherwise READ: a single-token name the normaliser rejects is a counted drop in every one of
// the three, never a refusal, so without refuseEmbeddedBOM the document applies with the rest
// of the body and replaces the feed. The assert is therefore not just "an error" — it names
// line 2 and quotes the mark, which no other guard in any dialect does for this body.
func TestMidDocumentBOMRefusesTheDocument(t *testing.T) {
	const bom = "\ufeff"
	cases := []struct {
		name string
		open func(io.Reader) Adapter
		body string
	}{
		{"hosts", func(r io.Reader) Adapter { return NewHosts(r, testSource) },
			"0.0.0.0 first.example.com\n" + bom + "second.example.com\n"},
		{"adblock", func(r io.Reader) Adapter { return NewAdblock(r, testSource) },
			"||first.example.com^\n" + bom + "second.example.com\n"},
		{"rpz", func(r io.Reader) Adapter { return NewRPZ(r, testSource) },
			"first.example.com CNAME .\n" + bom + "second.example.com CNAME .\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := drainAll(t, tc.open(strings.NewReader(tc.body)))
			if err == nil {
				t.Fatalf("a BOM on line 2 was accepted and the document applied: entries = %+v. "+
					"A one-token line the normaliser rejects is a drop, so without an explicit rule "+
					"this body replaces the feed instead of being refused", entries)
			}
			if !errors.Is(err, ErrUnparsable) {
				t.Fatalf("error = %v, want it to wrap ErrUnparsable", err)
			}
			if msg := err.Error(); !strings.Contains(msg, "line 2") {
				t.Fatalf("error = %q, want it to name line 2", msg)
			}
			if msg := err.Error(); !strings.Contains(msg, `\ufeffsecond.example.com`) {
				t.Fatalf("error = %q, want it to quote the line with the mark escaped", msg)
			}
		})
	}
}

// TestRefusalExcerptIsBounded keeps the quote an operator reads short and safe: a long line is
// cut, and a line made of bytes that are not text is escaped rather than written raw.
func TestRefusalExcerptIsBounded(t *testing.T) {
	long := "Error: " + strings.Repeat("x", 400) + "\n"
	_, err := drainAll(t, NewHosts(strings.NewReader(long), testSource))
	if err == nil {
		t.Fatal("a 400-character error line was accepted")
	}
	if strings.Contains(err.Error(), strings.Repeat("x", 200)) {
		t.Fatalf("the refusal quotes the whole line: %v", err)
	}
	if !strings.Contains(err.Error(), "(truncated)") {
		t.Fatalf("error = %q, want the quote marked as cut", err)
	}

	// A NUL and a cut UTF-8 lead byte are invisible in a log line unless they are escaped.
	_, err = drainAll(t, NewHosts(strings.NewReader("\x00\xe2\x82 Bad Gateway\n"), testSource))
	if err == nil {
		t.Fatal("a body of non-text bytes was accepted")
	}
	if !strings.Contains(err.Error(), `\x00`) {
		t.Fatalf("error = %q, want the NUL escaped so the operator can see it", err)
	}
}
