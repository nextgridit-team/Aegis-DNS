package verify

// The wire's own tests: what a record carries, what it refuses, and what a reader will not invent.
// Everything here runs without a socket, so it is cheap enough to be the first thing that fails
// when the record shape moves.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

func TestRequestRoundTripsItsID(t *testing.T) {
	when := time.Now().Add(time.Second).UTC().Truncate(time.Nanosecond)
	sent := Request{ID: "abc-7", Deadline: when, Patterns: []string{"ads.example.com"}, Expected: "nxdomain"}
	buf, err := encodeRequest(&sent)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if buf[len(buf)-1] != '\n' {
		t.Fatalf("record is not newline-terminated: %q", buf)
	}
	got, err := decodeRequest(buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ID != sent.ID {
		t.Fatalf("id = %q after a round trip, want %q: an answer matched to the wrong request is "+
			"the failure this field exists to prevent", got.ID, sent.ID)
	}
	if !got.Deadline.Equal(sent.Deadline) {
		t.Fatalf("deadline = %s, want %s", got.Deadline, sent.Deadline)
	}
	if len(got.Patterns) != 1 || got.Patterns[0] != "ads.example.com" || got.Expected != "nxdomain" {
		t.Fatalf("request changed in flight: %+v", got)
	}
	if err := got.validate(); err != nil {
		t.Fatalf("a request this build sent does not validate: %v", err)
	}
}

// TestRequestValidationNamesWhatIsMissing: the server answers a request it cannot serve, so the
// reason has to be the reason. A probe that is silently dropped leaves its caller to time out with
// no idea why.
func TestRequestValidationNamesWhatIsMissing(t *testing.T) {
	deadline := time.Now().Add(time.Second)
	cases := map[string]struct {
		req  Request
		want string
	}{
		"no id":       {Request{Deadline: deadline, Patterns: []string{"a.example"}, Expected: "allow"}, "no id"},
		"no deadline": {Request{ID: "1", Patterns: []string{"a.example"}, Expected: "allow"}, "no deadline"},
		"no patterns": {Request{ID: "1", Deadline: deadline, Expected: "allow"}, "no patterns"},
		"bad action":  {Request{ID: "1", Deadline: deadline, Patterns: []string{"a.example"}, Expected: "deny"}, `"deny"`},
	}
	for name, c := range cases {
		err := c.req.validate()
		if err == nil {
			t.Fatalf("%s: validated", name)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: error %q does not name %q", name, err, c.want)
		}
	}
}

func TestResponseCarriesTheEnginesOwnResult(t *testing.T) {
	probed := time.Now().UTC().Truncate(time.Nanosecond)
	results := []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Generation: 42, OK: true, Rcode: 3, Detail: "", ProbedAt: probed,
	}}
	buf, err := encodeResponse(Response{ID: "r1", Probes: probesOf(results)})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := decodeResponse(buf)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ID != "r1" {
		t.Fatalf("id = %q, want r1", got.ID)
	}
	back, err := verificationsOf(got)
	if err != nil {
		t.Fatalf("verifications: %v", err)
	}
	if len(back) != 1 {
		t.Fatalf("probes = %d, want 1", len(back))
	}
	v := back[0]
	if v.Generation != 42 || v.Rcode != 3 || !v.OK || v.Observed != policy.ActionNXDomain ||
		v.Expected != policy.ActionNXDomain || !v.ProbedAt.Equal(probed) {
		t.Fatalf("the engine's result changed in flight: %+v", v)
	}
	if !strings.Contains(string(buf), `"generation":42`) || !strings.Contains(string(buf), `"rcode":3`) {
		t.Fatalf("record does not state the evidence an operator reads: %s", buf)
	}
}

// TestUnknownActionTokenIsRefused keeps the reader strict. The transport is local, but "a peer that
// sends a token I do not know means allow" is how a probe reports a verdict it never observed.
func TestUnknownActionTokenIsRefused(t *testing.T) {
	_, err := verificationsOf(Response{ID: "r", Probes: []Probe{{Pattern: "a.example", Expected: "allow", Observed: "blocked"}}})
	if err == nil {
		t.Fatal("an unknown observed token was read as a verdict")
	}
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("error does not quote the token: %v", err)
	}
	_, err = verificationsOf(Response{ID: "r", Probes: []Probe{{Pattern: "a.example", Expected: "deny", Observed: "allow"}}})
	if err == nil {
		t.Fatal("an unknown expected token was read as a verdict")
	}
}

func TestOversizedRecordIsRefusedWithItsSize(t *testing.T) {
	big := strings.Repeat("x", MaxRecord)
	_, err := encodeRequest(&Request{ID: "1", Deadline: time.Now().Add(time.Second), Patterns: []string{big}, Expected: "allow"})
	if err == nil {
		t.Fatal("an oversized request was handed to the transport")
	}
	if !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("refusal does not wrap ErrRecordTooLarge: %v", err)
	}
	if !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("refusal does not name the size it would have carried: %v", err)
	}
}

// TestTruncatedRecordIsRefused: a datagram cut short is not a smaller request. Reading it as one
// would probe a pattern the caller did not send.
func TestTruncatedRecordIsRefused(t *testing.T) {
	full, err := encodeRequest(&Request{ID: "1", Deadline: time.Now().Add(time.Second), Patterns: []string{"ads.example.com"}, Expected: "nxdomain"})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if _, err := decodeRequest(full[:len(full)/2]); err == nil {
		t.Fatal("a truncated record decoded as a request")
	}
	if _, err := decodeRequest([]byte("not json\n")); err == nil {
		t.Fatal("a non-record decoded as a request")
	}
	if _, err := decodeResponse([]byte("{\"id\":\n")); err == nil {
		t.Fatal("a truncated response decoded as an answer")
	}
}

// TestRequestDigestIsTheQuestion: the digest has to change when any part of what was asked changes,
// or it is a request id by another name. Each field is moved one at a time.
func TestRequestDigestIsTheQuestion(t *testing.T) {
	base := Request{ID: "q1", Deadline: time.Unix(1700000000, 0).UTC(),
		Patterns: []string{"a.example", "b.example"}, Expected: "nxdomain"}
	want := base.digest()
	if want == "" {
		t.Fatal("the request has no digest")
	}
	moves := map[string]func(*Request){
		"id":       func(r *Request) { r.ID = "q2" },
		"deadline": func(r *Request) { r.Deadline = r.Deadline.Add(time.Nanosecond) },
		"expected": func(r *Request) { r.Expected = "allow" },
		"pattern":  func(r *Request) { r.Patterns = []string{"a.example", "c.example"} },
		"order":    func(r *Request) { r.Patterns = []string{"b.example", "a.example"} },
		"one more": func(r *Request) { r.Patterns = []string{"a.example", "b.example", "c.example"} },
	}
	for name, move := range moves {
		moved := base
		move(&moved)
		if moved.digest() == want {
			t.Fatalf("the digest did not change when the %s did: an answer to another question "+
				"would be accepted as this one's", name)
		}
	}
	// No pattern can stand in for a field boundary: a name that swallows the next field's bytes is a
	// different question, and length prefixes are what keep the digest from reading it as the same.
	split := Request{ID: "q1", Deadline: base.Deadline, Patterns: []string{"a.example\",\"nxdomain"}, Expected: "nxdomain"}
	if split.digest() == base.digest() {
		t.Fatal("a pattern containing another field's bytes produced the same digest")
	}
}

// TestAnswerMustEchoTheQuestion: the response carries the digest it answers, and the request's own
// binding check refuses a reply that is about a different set of patterns. Correlation by id is not
// correlation - the id names the message, the digest names the question.
func TestAnswerMustEchoTheQuestion(t *testing.T) {
	req := Request{ID: "q1", Deadline: time.Now().Add(time.Second).UTC(),
		Patterns: []string{"a.example", "b.example"}, Expected: "nxdomain"}
	if _, err := encodeRequest(&req); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if req.Digest == "" {
		t.Fatal("encodeRequest did not fill the digest a peer must echo")
	}
	if req.Digest != req.digest() {
		t.Fatalf("digest on the wire = %q, want the request's own %q", req.Digest, req.digest())
	}

	ok := []Probe{{Pattern: "a.example", Expected: "nxdomain"}, {Pattern: "b.example", Expected: "nxdomain"}}
	if err := req.bindsTo(ok); err != nil {
		t.Fatalf("the exact answer was refused: %v", err)
	}
	reordered := []Probe{{Pattern: "b.example", Expected: "nxdomain"}, {Pattern: "a.example", Expected: "nxdomain"}}
	if err := req.bindsTo(reordered); err != nil {
		t.Fatalf("a result set that is the requested set in another order was refused: %v", err)
	}
	cases := map[string]struct {
		probes []Probe
		want   string
	}{
		"another name": {[]Probe{{Pattern: "a.example", Expected: "nxdomain"}, {Pattern: "some.other.name.example", Expected: "nxdomain"}},
			"did not ask about"},
		"one short": {[]Probe{{Pattern: "a.example", Expected: "nxdomain"}}, "requested pattern"},
		"one extra": {[]Probe{{Pattern: "a.example", Expected: "nxdomain"}, {Pattern: "b.example", Expected: "nxdomain"},
			{Pattern: "c.example", Expected: "nxdomain"}}, "requested pattern"},
		"wrong expectation": {[]Probe{{Pattern: "a.example", Expected: "allow"}, {Pattern: "b.example", Expected: "nxdomain"}},
			"asked to observe"},
		"duplicate instead of the second": {[]Probe{{Pattern: "a.example", Expected: "nxdomain"}, {Pattern: "a.example", Expected: "nxdomain"}},
			"did not ask about"},
	}
	for name, c := range cases {
		err := req.bindsTo(c.probes)
		if err == nil {
			t.Fatalf("%s: an answer that is not this question's was accepted", name)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: error %q does not say %q", name, err, c.want)
		}
	}
}

// TestRequestWithARewrittenPatternIsRefused: the digest is what makes the request tamper-evident at
// the far end. A record whose pattern was changed without recomputing the digest is not the request
// that was sent, and answering it would probe a name the caller never asked about.
func TestRequestWithARewrittenPatternIsRefused(t *testing.T) {
	sent := Request{ID: "q1", Deadline: time.Now().Add(time.Second).UTC(),
		Patterns: []string{"probe.blocked.synthetic.test."}, Expected: "nxdomain"}
	buf, err := encodeRequest(&sent)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	tampered := strings.Replace(string(buf), "probe.blocked.synthetic.test.", "some.other.name.example", 1)
	_, err = decodeRequest([]byte(tampered))
	if err == nil {
		t.Fatal("a request whose pattern was rewritten under its digest was decoded and would be answered")
	}
	if !strings.Contains(err.Error(), "digest") {
		t.Fatalf("error %q does not name the digest", err)
	}
	// Accepting an absent digest is deliberate: a peer written against the earlier record shape is
	// answered, and the answer computes the truth from what this process decoded. It cannot be used
	// to smuggle a wrong digest through, which the case above holds.
	noDigest := strings.Replace(string(buf), `"digest":"`+sent.Digest+`"`, `"digest":""`, 1)
	got, err := decodeRequest([]byte(noDigest))
	if err != nil {
		t.Fatalf("a request from a peer that predates the digest was refused: %v", err)
	}
	if got.digest() != sent.digest() {
		t.Fatal("a digest-less request did not recover the digest of what it carries")
	}
}
