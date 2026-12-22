package verify

// The wire form of one verification request and the answer to it, carried over an AF_UNIX
// SOCK_DGRAM socket: one newline-terminated JSON record per datagram, in both directions.
//
// Why a second Unix-socket dialect exists at all, and why it is deliberately NOT the query log's:
// the query log is fire-and-forget and non-blocking because a query must never wait on the
// management plane. A probe is the opposite kind of caller — a management-plane request that has
// already agreed to wait — so this channel is request/response, every request carries a deadline,
// and every response carries the request's id. The id is what makes a late answer to an abandoned
// probe harmless: a response whose id does not match the one in flight is discarded and counted,
// never read as the answer to a later probe. The two transports share a socket directory, a bind
// path (internal/unixgram), a 4 KiB bound and a counted-drop rule; they do not share a direction.
//
// The response carries exactly what the engine's Verify returns — per-pattern ok, generation,
// rcode, detail, and the answer set — so the REST layer's Observed shape needs no translation
// here. The only derived value in this file is the action token, and it is the same three tokens
// the query log writes.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// MaxRecord is the largest record either direction carries, newline included. A datagram above it
// is refused by whoever would send it and counted as dropped by whoever would have read it: the
// bound is stated once so neither end has to guess what the other accepts. It is the query log's
// bound on purpose — a probe is one pattern and one verdict today, and a bound an operator has to
// remember twice is a bound an operator will get wrong.
const MaxRecord = 4096

// Request is one verification request. Every field is required: Expected names the action the
// caller expects each pattern to be observed with, and Deadline is absolute (both processes run on
// one host, so there is one clock) because a request without a horizon is a request the resolver
// cannot refuse to spend time on.
//
// Digest is filled in by the encoder and is not a caller-supplied field: it is a hash of exactly
// what this request asks — its id, its deadline, its patterns in order, the action they are
// expected to be observed with, and the client tag the question is asked for. The answer must echo it, and it is what makes correlation by id
// alone insufficient: an id says "this is about the message with that name", a digest says "this
// is about that question", and only the second can stop a reply about some other name from being
// read as an observation of this one.
//
// It binds the question, never the answer. Two peers can send the same digest, and the one that
// owns the socket can send it beside any verdict and any generation it likes; who may answer is
// decided by the socket's peer credentials and the path's permissions, not by this field.
type Request struct {
	ID       string    `json:"id"`
	Deadline time.Time `json:"deadline"`
	Patterns []string  `json:"patterns"`
	Expected string    `json:"expected"`
	// ClientTag is the identity the data plane would resolve for the source a probe asks
	// about. It is empty for an unscoped question. Without it a scoped policy can only be
	// probed as though it applied to no client, which is exactly the answer "allow".
	ClientTag string `json:"client_tag,omitempty"`
	// SourceAddr is the source address a probe asks from, spelled as one address
	// (not a prefix). It is empty for a question with no address, which is the
	// question an unbound or replayed source asks; a network-scoped rule does not
	// admit it, so a rule scoped to a prefix must be probed with an address
	// inside that prefix or the probe will report it as absent.
	SourceAddr string `json:"source_addr,omitempty"`
	Digest     string `json:"digest"`
}

// Probe is one pattern's observed verdict, field for field the engine's own result.
//
// Answers is carried and is empty in this build: the engine's probe pushes a pattern through the
// evaluator and never contacts an upstream, so it cannot observe addresses and will not invent
// them. The field exists because the REST layer's ObservedAnswer has one, and a wire that dropped
// it would make the two shapes differ for no reason.
type Probe struct {
	Pattern    string    `json:"pattern"`
	Expected   string    `json:"expected"`
	Observed   string    `json:"observed"`
	Generation uint64    `json:"generation"`
	OK         bool      `json:"ok"`
	Rcode      int       `json:"rcode"`
	Detail     string    `json:"detail,omitempty"`
	Answers    []string  `json:"answers,omitempty"`
	ProbedAt   time.Time `json:"probed_at"`
}

// Response is the answer to one request. Error is the resolver refusing the request — it holds no
// published set, or the request outlived its deadline before it was served — and it is a distinct
// answer from "the pattern was observed to be allowed", which is a Probe with OK false.
//
// Digest echoes the request's digest. It is present on every answer this build sends, including a
// refusal, so an answer to anything other than this request can be discarded without reading a
// single verdict out of it.
type Response struct {
	ID     string  `json:"id"`
	Digest string  `json:"digest"`
	Error  string  `json:"error,omitempty"`
	Probes []Probe `json:"probes,omitempty"`
}

// digest is the identity of the question: a hash over the request's id, its deadline, the action it
// expects, its patterns in order, the client tag the question is asked for, and the source address
// it is asked from. The source is hashed as the address it names, not the spelling the
// sender used, so a 4-in-6 spelling and its IPv4 spelling are one question rather
// than two. Length prefixes separate the fields, so no pattern can spell its way into
// another field's position; the deadline is hashed as UTC nanoseconds so the same instant hashes
// the same in both processes whatever location the decoded time carries.
func (r Request) digest() string {
	h := sha256.New()
	// A hash.Hash's writes cannot fail; the record's bound is enforced by encode, and the digest is
	// only ever computed over a request that got that far. The unchecked writes are deliberate and
	// bounded, not overlooked.
	digestField(h, "aegis-verify/1")
	digestField(h, r.ID)
	digestField(h, strconv.FormatInt(r.Deadline.UTC().UnixNano(), 10))
	digestField(h, r.Expected)
	digestField(h, strconv.Itoa(len(r.Patterns)))
	for _, p := range r.Patterns {
		digestField(h, p)
	}
	digestField(h, r.ClientTag)
	source := r.SourceAddr
	if a, err := parseSource(r.SourceAddr); err == nil && a.IsValid() {
		source = a.String()
	}
	digestField(h, source)
	return hex.EncodeToString(h.Sum(nil))
}

// digestField writes one length-prefixed field into a digest. The length prefix is what stops a
// value from spelling its way into the next field's position, which is the only way a digest over
// concatenated strings can be made to say two different things.
func digestField(h io.Writer, s string) {
	_, _ = fmt.Fprintf(h, "\x00%d:%s", len(s), s)
}

// bindsTo reports whether probes is exactly the result set this request asked for: one result per
// requested pattern, each naming a pattern the request named, each expected to be observed with the
// action the request asked to observe. A reply that names a pattern this request did not ask about,
// omits one it did, or answers with a different expectation, is not an answer to this question —
// correlation by id alone would let a peer stamp a generation this process never asked about.
//
// Duplicate patterns are counted, not collapsed: asking twice for one name is asking for two
// results, and a reply carrying one has not answered it.
func (r Request) bindsTo(probes []Probe) error {
	if len(probes) != len(r.Patterns) {
		return fmt.Errorf("verify: answer carries %d result(s) for %d requested pattern(s)",
			len(probes), len(r.Patterns))
	}
	want := make(map[string]int, len(r.Patterns))
	for _, p := range r.Patterns {
		want[p]++
	}
	for _, p := range probes {
		if want[p.Pattern] == 0 {
			return fmt.Errorf("verify: answer names pattern %q, which this request did not ask about", p.Pattern)
		}
		want[p.Pattern]--
		if p.Expected != r.Expected {
			return fmt.Errorf("verify: answer for %q expects %q, but the request asked to observe %q",
				p.Pattern, p.Expected, r.Expected)
		}
	}
	for pattern, n := range want {
		if n > 0 {
			return fmt.Errorf("verify: answer omits requested pattern %q", pattern)
		}
	}
	return nil
}

func encode(v any) ([]byte, error) {
	buf, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("verify: marshal record: %w", err)
	}
	buf = append(buf, '\n')
	if len(buf) > MaxRecord {
		return nil, fmt.Errorf("%w: %d bytes", ErrRecordTooLarge, len(buf))
	}
	return buf, nil
}

// encodeRequest writes one request with its digest filled in. The digest is the encoder's job so
// that no caller can send a request whose stated identity disagrees with what it asks, and so that
// every field an answer has to be bound to passes through the same function on both ends.
// encodeRequest seals the request with the digest of what it asks and encodes it. It takes a
// pointer because the caller must send the very request it computed its expectation from: sealing a
// copy would leave the caller holding an unsealed request to compare answers against, which is how a
// digest check quietly stops checking anything.
func encodeRequest(r *Request) ([]byte, error) {
	r.Digest = r.digest()
	return encode(*r)
}

func encodeResponse(r Response) ([]byte, error) { return encode(r) }

// decodeRequest reads one datagram and refuses anything it cannot act on. The ID is checked
// separately by the caller: a record with no id cannot be answered, while one with an id and a bad
// field can be answered with the reason, which is the difference between a caller that waits and a
// caller that learns.
func decodeRequest(buf []byte) (Request, error) {
	var r Request
	if err := json.Unmarshal(trimSpace(buf), &r); err != nil {
		return Request{}, fmt.Errorf("verify: request is not a record this build can read: %w", err)
	}
	// The source is read into the address it names, so the record's spelling
	// becomes the question's spelling: a 4-in-6 sender and an IPv4 sender ask the
	// same thing and get the same digest. An unparseable field is left for
	// validate() to refuse with the reason.
	if a, err := parseSource(r.SourceAddr); err == nil && a.IsValid() {
		r.SourceAddr = a.String()
	}
	if r.Digest != "" && r.Digest != r.digest() {
		// A request whose digest does not describe its own contents was garbled in flight or
		// assembled by something that does not speak this protocol. Answering it would echo an
		// identity nobody can check, so it is refused before the rule table is walked. An absent
		// digest is accepted and filled in by the answer, so a peer written against the earlier
		// shape is answered rather than silently dropped — the echo it receives is the truth of
		// the request it sent, computed here from what actually arrived.
		return Request{}, fmt.Errorf("verify: request digest %q does not describe the request it arrived on", r.Digest)
	}
	return r, nil
}

// validate is the field check, split from decoding so the server can answer a bad request instead
// of leaving its caller to time out.
func (r Request) validate() error {
	if r.ID == "" {
		return fmt.Errorf("verify: request carries no id")
	}
	if r.Deadline.IsZero() {
		return fmt.Errorf("verify: request carries no deadline")
	}
	if len(r.Patterns) == 0 {
		return fmt.Errorf("verify: request carries no patterns")
	}
	if _, err := parseAction(r.Expected); err != nil {
		return err
	}
	if _, err := parseSource(r.SourceAddr); err != nil {
		return err
	}
	return nil
}

// parseSource reads the request's source address. An empty string is the valid
// "no address" question and yields the zero Addr; anything else must parse as
// exactly one address, with no zone — a probe asks "what would the engine answer
// this source", and a source with a zone is not a question the data plane can
// be asked. The address is unmapped so a 4-in-6 spelling of an IPv4 address
// asks the same question the packet path asks, not a family-mismatched one.
func parseSource(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("verify: source_addr %q is not one address", s)
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("verify: source_addr %q carries a zone, which the data plane never resolves", s)
	}
	return a.Unmap(), nil
}

func decodeResponse(buf []byte) (Response, error) {
	var r Response
	if err := json.Unmarshal(trimSpace(buf), &r); err != nil {
		return Response{}, fmt.Errorf("verify: response is not a record this build can read: %w", err)
	}
	return r, nil
}

func trimSpace(buf []byte) []byte {
	for len(buf) > 0 && (buf[len(buf)-1] == '\n' || buf[len(buf)-1] == '\r' || buf[len(buf)-1] == ' ') {
		buf = buf[:len(buf)-1]
	}
	for len(buf) > 0 && (buf[0] == '\n' || buf[0] == '\r' || buf[0] == ' ') {
		buf = buf[1:]
	}
	return buf
}

// probesOf is the resolver's side of the mapping: the engine's results, copied field for field.
func probesOf(results []dns.Verification) []Probe {
	out := make([]Probe, 0, len(results))
	for _, v := range results {
		out = append(out, Probe{
			Pattern:    v.Pattern,
			Expected:   actionToken(v.Expected),
			Observed:   actionToken(v.Observed),
			Generation: v.Generation,
			OK:         v.OK,
			Rcode:      v.Rcode,
			Detail:     v.Detail,
			ProbedAt:   v.ProbedAt,
		})
	}
	return out
}

// verificationsOf is the caller's side, refusing an action token it does not recognise rather than
// guessing: a probe result the reader had to interpret is not an observation.
func verificationsOf(response Response) ([]dns.Verification, error) {
	out := make([]dns.Verification, 0, len(response.Probes))
	for _, p := range response.Probes {
		expected, err := parseAction(p.Expected)
		if err != nil {
			return nil, fmt.Errorf("verify: response for pattern %q: %w", p.Pattern, err)
		}
		observed, err := parseAction(p.Observed)
		if err != nil {
			return nil, fmt.Errorf("verify: response for pattern %q: %w", p.Pattern, err)
		}
		out = append(out, dns.Verification{
			Pattern:    p.Pattern,
			Expected:   expected,
			Observed:   observed,
			Generation: p.Generation,
			OK:         p.OK,
			ProbedAt:   p.ProbedAt,
			Detail:     p.Detail,
			Rcode:      p.Rcode,
		})
	}
	return out, nil
}

// actionToken writes the three documented action tokens. policy.Action has MarshalText but no
// parser, so the writer and the reader are kept together here where the reader can be strict.
func actionToken(a policy.Action) string {
	switch a {
	case policy.ActionAllow:
		return "allow"
	case policy.ActionNXDomain:
		return "nxdomain"
	case policy.ActionNoData:
		return "nodata"
	default:
		return ""
	}
}

func parseAction(s string) (policy.Action, error) {
	switch s {
	case "allow":
		return policy.ActionAllow, nil
	case "nxdomain":
		return policy.ActionNXDomain, nil
	case "nodata":
		return policy.ActionNoData, nil
	default:
		return 0, fmt.Errorf("verify: action %q is not one the engine emits", s)
	}
}
