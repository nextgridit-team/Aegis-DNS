package verify

// The source_addr half of the wire: what it carries, what it refuses, and that it is
// part of the question a digest names. These run without a socket, like wire_test.go.

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestSourceAddrRoundTrips: the address a probe speaks for travels with the request,
// and the 4-in-6 spelling a dual-stack sender might hand over is normalised to the
// v4 address it names — the resolver evaluates the question the packet path would ask.
func TestSourceAddrRoundTrips(t *testing.T) {
	sent := Request{ID: "q1", Deadline: time.Now().Add(time.Second).UTC(),
		Patterns: []string{"a.example"}, Expected: "nxdomain", SourceAddr: "::ffff:203.0.113.7"}
	buf, err := encodeRequest(&sent)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeRequest(buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.SourceAddr != "203.0.113.7" {
		t.Fatalf("source_addr = %q, want \"203.0.113.7\" (the v4 address the 4-in-6 spelling names)", got.SourceAddr)
	}
	if err := got.validate(); err != nil {
		t.Fatalf("a request this build sent does not validate: %v", err)
	}

	// Absent is the no-address question, and it validates: a rule table with no scope
	// can still be asked the unscoped question.
	bare := Request{ID: "q2", Deadline: sent.Deadline, Patterns: []string{"a.example"}, Expected: "nxdomain"}
	if bare.SourceAddr != "" {
		t.Fatal("a request that set no source carries one")
	}
	if _, err := parseSource(bare.SourceAddr); err != nil {
		t.Fatalf("an absent source does not parse as the no-address question: %v", err)
	}
}

// TestSourceAddrRefusesWhatIsNotOneAddress: a prefix is not an address (a scope is
// many addresses and the question is asked from one of them), a zone never names a
// source the kernel will report, and two addresses is two questions.
func TestSourceAddrRefusesWhatIsNotOneAddress(t *testing.T) {
	for _, bad := range []string{"203.0.113.0/24", "2001:db8::1%eth0", "203.0.113.7 203.0.113.8", "not-an-address"} {
		req := Request{ID: "q1", Deadline: time.Now().Add(time.Second), Patterns: []string{"a.example"},
			Expected: "nxdomain", SourceAddr: bad}
		if err := req.validate(); err == nil {
			t.Fatalf("source_addr %q validated", bad)
		} else if !strings.Contains(err.Error(), "source_addr") {
			t.Fatalf("source_addr %q: error %q does not name the field", bad, err)
		}
	}
}

// TestSourceAddrIsPartOfTheQuestion: a probe's identity is its digest, so the source
// it speaks for has to move the digest — an answer for one source must not be accepted
// as another's.
func TestSourceAddrIsPartOfTheQuestion(t *testing.T) {
	base := Request{ID: "q1", Deadline: time.Unix(1700000000, 0).UTC(),
		Patterns: []string{"a.example"}, Expected: "nxdomain", SourceAddr: "203.0.113.7"}
	want := base.digest()
	if want == "" {
		t.Fatal("the request has no digest")
	}
	for name, addr := range map[string]string{
		"another address": "203.0.113.8",
		"another family":  "2001:db8::7",
		"no address":      "",
	} {
		moved := base
		moved.SourceAddr = addr
		if moved.digest() == want {
			t.Fatalf("the digest did not change when the source became %s (%s): an answer for one "+
				"source would be accepted as another's", addr, name)
		}
	}
	// The unmapped form is the same question, not a different one: 4-in-6 is a
	// spelling of the v4 address, and normalising before the digest is what keeps
	// the two spellings from being two answers to one question.
	mapped := base
	mapped.SourceAddr = "::ffff:203.0.113.7"
	if mapped.digest() != want {
		t.Fatal("the 4-in-6 spelling of the same source produced a different digest")
	}
	if _, err := netip.ParseAddr("203.0.113.7"); err != nil {
		t.Fatalf("probe address: %v", err)
	}
}
