package verify

// The two ends over a real AF_UNIX socket: what a probe observes, what a missing engine looks like,
// what a stale answer does, and what happens when the caller stops reading. The stub rule table
// answers what each test decides, so these tests grade the channel rather than the evaluator
// (internal/dns proves the evaluator on its own).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// stubTable is a live rule table whose answers the test decides, and which records what it was
// asked so the assertion can be about the probe that reached it rather than about the reply alone.
//
// The record is written on the serving goroutine and read on the test's, so it is behind a mutex.
// That was latent until the answer counter moved ahead of the write: while the count came after the
// send, the append almost always landed before the client returned, and -race -count=1 never saw the
// pair. It is the same class of defect one layer into the test, and the next person to reach for
// -count=2 while checking a flake would meet it instead of the flake.
type stubTable struct {
	mu      sync.Mutex
	results []dns.Verification
	err     error
	seen    [][]string
	expects []policy.Action
}

func (s *stubTable) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error) {
	s.mu.Lock()
	s.seen = append(s.seen, patterns)
	s.expects = append(s.expects, expected)
	s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return s.results, nil
}

// observed reports what the table was asked, copied under the lock so an assertion cannot read a
// slice the serving goroutine is still appending to.
func (s *stubTable) observed() (seen [][]string, expects []policy.Action) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]string(nil), s.seen...), append([]policy.Action(nil), s.expects...)
}

// socketPair starts a server in a temporary directory and returns a client bound beside it. A
// relative path is used on purpose: a UNIX socket path is capped at 107 bytes and a test directory
// under a deep scratch path would fail with EINVAL before anything under test ran.
func socketPair(t *testing.T, table Prober) (*Server, *Client) {
	t.Helper()
	t.Chdir(t.TempDir())
	server, err := Listen("verify.sock", table, nil)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if err := server.Close(); err != nil {
			t.Logf("close server: %v", err)
		}
	})
	client, err := NewClient("verify.sock", 500*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return server, client
}

// waitForCounters polls the server's counters until want is satisfied or a short deadline passes,
// and returns the last reading either way. The counters are atomic and the caller can outrun the
// serving goroutine; a fixed sleep would make the suite slower for no more certainty, and no wait
// at all is what turned a green tree red under a full gate run.
func waitForCounters(t *testing.T, server *Server, want func(Counters) bool) Counters {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c := server.Counters()
		if want(c) || time.Now().After(deadline) {
			return c
		}
		time.Sleep(time.Millisecond)
	}
}

func TestProbeAnswersFromTheLiveRuleTable(t *testing.T) {
	table := &stubTable{results: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Generation: 12, OK: true, Rcode: 3, ProbedAt: time.Now().UTC(),
	}}}
	server, client := socketPair(t, table)

	got, err := client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(got) != 1 || got[0].Generation != 12 || got[0].Rcode != 3 || !got[0].OK {
		t.Fatalf("observation = %+v, want the stub's generation 12 / rcode 3 / ok", got)
	}
	seen, expects := table.observed()
	if len(seen) != 1 || len(seen[0]) != 1 || seen[0][0] != "ads.example.com" {
		t.Fatalf("the live table was asked %v, want the caller's pattern", seen)
	}
	if len(expects) != 1 || expects[0] != policy.ActionNXDomain {
		t.Fatalf("the live table was asked to expect %v, want nxdomain", expects)
	}
	// The answer is counted before it is written, so this normally reads settled counters on the
	// first attempt. The wait is not a substitute for that ordering - it is what makes the test
	// measure the counters rather than the scheduler: a gate run that puts this goroutine behind a
	// hundred others must not turn a correct answer into a red build.
	if c := waitForCounters(t, server, func(c Counters) bool { return c.Answered == 1 && c.Failed == 0 && c.Dropped == 0 }); c.Answered != 1 || c.Failed != 0 || c.Dropped != 0 {
		t.Fatalf("server counters = %+v, want one answer and nothing lost", c)
	}
	// The third client counter is the answer itself: without it a reader of the stats route sees
	// the losses and has to infer that anything was ever probed.
	if client.Answered() != 1 || client.Failed() != 0 || client.Dropped() != 0 {
		t.Fatalf("client counters = answered %d failed %d dropped %d, want 1/0/0",
			client.Answered(), client.Failed(), client.Dropped())
	}
}

// TestAbsentSocketIsATypedFailure is the shipped negative: no resolver to ask is a named failure
// that carries the path, not an empty observation. A caller that read nil as "nothing to verify"
// would stamp a policy's enforcement without a probe ever running.
func TestAbsentSocketIsATypedFailure(t *testing.T) {
	t.Chdir(t.TempDir())
	client, err := NewClient("absent.sock", 200*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	if err == nil {
		t.Fatal("a probe against a socket nothing bound succeeded")
	}
	if !Is(err, FaultUnreachable) {
		t.Fatalf("fault = %v, want unreachable: %v", err, err)
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error is not typed: %T", err)
	}
	if e.Path != "absent.sock" {
		t.Fatalf("error names %q, want the socket that was asked", e.Path)
	}
	if client.Failed() != 1 {
		t.Fatalf("failed = %d, want 1: unavailability has to be countable", client.Failed())
	}
}

// TestSilentResolverIsATimeout: the socket exists and nothing answers on it. That is the resolver
// up but wedged, and it must be reported as a timeout rather than as an answer.
func TestSilentResolverIsATimeout(t *testing.T) {
	t.Chdir(t.TempDir())
	// The listener the server would have bound, with no serving loop behind it: datagrams arrive
	// and are never read, which is what a wedged resolver looks like from here.
	silent, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind silent socket: %v", err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	client, err := NewClient("verify.sock", 150*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	start := time.Now()
	_, err = client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a probe with no answer succeeded")
	}
	if !Is(err, FaultTimeout) {
		t.Fatalf("fault = %v, want timeout: %v", err, err)
	}
	if elapsed > time.Second {
		t.Fatalf("the deadline was not honoured: waited %s for a 150ms timeout", elapsed)
	}
}

// TestRefusedProbeCarriesTheEnginesReason: the resolver answering "I cannot serve this" is an
// observation of nothing, and its reason has to reach the caller — "the probe failed" without the
// engine's sentence is the report that cannot be acted on.
func TestRefusedProbeCarriesTheEnginesReason(t *testing.T) {
	table := &stubTable{err: errors.New("dns: verify called before any compiled set was published")}
	server, client := socketPair(t, table)

	_, err := client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	if err == nil {
		t.Fatal("a refused probe produced an observation")
	}
	if !Is(err, FaultRefused) {
		t.Fatalf("fault = %v, want refused: %v", err, err)
	}
	if want := "before any compiled set"; !strings.Contains(err.Error(), want) {
		t.Fatalf("the engine's reason did not reach the caller: %v", err)
	}
	if c := server.Counters(); c.Failed != 1 || c.Answered != 0 || c.Dropped != 0 {
		t.Fatalf("server counters = %+v, want one refusal, no answer and no dropped reply", c)
	}
	// The same probe, read from the caller: a refusal is not an observation, and the client's
	// dropped counts answers that arrived and could not be used, which this is not.
	if client.Answered() != 0 || client.Dropped() != 0 {
		t.Fatalf("client answered %d dropped %d, want 0/0 for a refusal",
			client.Answered(), client.Dropped())
	}
}

// TestRefusalAfterADroppedAnswerIsOneFactNotTwo is the precedence between Dropped and Failed at the
// one point where both are in reach: answers for this request arrived and were unusable, and then a
// refusal carrying this request's id and digest arrived. A refusal is a request with no observation,
// which is normally Failed — but this request already has answers filed under Dropped, and one probe
// must be one fact, so nothing else moves. The branch that says so (`if unusable == 0`) is the whole
// subject: without it the same probe lands in both counters, and an operator reading either number
// cannot tell what happened.
func TestRefusalAfterADroppedAnswerIsOneFactNotTwo(t *testing.T) {
	t.Chdir(t.TempDir())
	conn, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, MaxRecord+1)
		n, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		req, err := decodeRequest(buf[:n])
		if err != nil {
			return
		}
		// One datagram this build cannot read, then the engine's refusal for the same request.
		// AF_UNIX preserves the order one sender writes them in.
		_, _ = conn.WriteToUnix([]byte("{not a record\n"), from)
		refusal, err := encodeResponse(Response{ID: req.ID, Digest: req.Digest,
			Error: "the rule table holds no published set"})
		if err != nil {
			return
		}
		_, _ = conn.WriteToUnix(refusal, from)
	}()

	client, err := NewClient("verify.sock", 500*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	if err == nil {
		t.Fatal("a refusal after an unusable answer produced an observation")
	}
	if !Is(err, FaultRefused) {
		t.Fatalf("fault = %v, want refused: the engine answered and said why", err)
	}
	if client.Dropped() != 1 || client.Failed() != 0 {
		t.Fatalf("counters = dropped %d failed %d, want 1/0: the answer arrived and was unusable "+
			"before the refusal, so the probe is already filed as dropped and the refusal must not "+
			"also file it as failed", client.Dropped(), client.Failed())
	}
}

// TestStaleAnswerIsDiscardedNotMatched is why every record carries an id. A peer answers the probe
// in flight with an answer to a request that is no longer waiting; the client must discard it and
// keep reading, because that observation belongs to another probe.
func TestStaleAnswerIsDiscardedNotMatched(t *testing.T) {
	t.Chdir(t.TempDir())
	conn, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, MaxRecord+1)
		n, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		req, err := decodeRequest(buf[:n])
		if err != nil {
			return
		}
		stale, _ := encodeResponse(Response{ID: "someone-else", Digest: req.Digest, Probes: []Probe{{
			Pattern: "ads.example.com", Expected: "nxdomain", Observed: "allow", OK: false, Rcode: 0,
		}}})
		// The honest answer echoes what the request asked. A peer that names another question - a
		// different pattern, or a digest that is not this request's - is refused before its
		// verdicts are read, which is the next test.
		fresh, _ := encodeResponse(Response{ID: req.ID, Digest: req.Digest, Probes: []Probe{{
			Pattern: "ads.example.com", Expected: "nxdomain", Observed: "nxdomain", OK: true,
			Rcode: 3, Generation: 77,
		}}})
		_, _ = conn.WriteToUnix(stale, from)
		_, _ = conn.WriteToUnix(fresh, from)
	}()

	client, err := NewClient("verify.sock", 500*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	got, err := client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(got) != 1 || got[0].Generation != 77 || !got[0].OK {
		t.Fatalf("observation = %+v, want the answer carrying this request's id", got)
	}
	if client.Dropped() != 1 {
		t.Fatalf("dropped = %d, want the stale answer counted", client.Dropped())
	}
	// And the same probe is an observation: the stale answer was discarded and the honest one read.
	// This is the case that makes "one probe, one counter" false if it is said of all three, and the
	// published field descriptions say exactly this instead.
	if client.Answered() != 1 {
		t.Fatalf("answered = %d beside dropped = %d, want 1/1: the honest answer arrived and was used",
			client.Answered(), client.Dropped())
	}
}

// TestOneDatagramFromAnUnboundPeerDoesNotKillTheResolver is the class, not the line. An AF_UNIX
// datagram socket does not require a sender to bind a name, so a local process that never binds can
// put a request on this socket. Such a datagram arrives with no return address, and there is nothing
// to answer — the only correct handling is to drop it and count it. Before the guard, the resolver
// read `a.Name` off a nil address and died: exit 2, DNS dead, one packet, no privileges needed.
func TestOneDatagramFromAnUnboundPeerDoesNotKillTheResolver(t *testing.T) {
	table := &stubTable{results: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Generation: 3, OK: true, Rcode: 3, ProbedAt: time.Now().UTC(),
	}}}
	server, client := socketPair(t, table)

	// An unbound sender: DialUnix with a nil local address creates a socket the kernel never named,
	// which is exactly what the local attacker has.
	raw, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: server.path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("dial from an unbound socket: %v", err)
	}
	defer func() { _ = raw.Close() }()
	req, err := encodeRequest(&Request{
		ID: "unbound-1", Deadline: time.Now().Add(5 * time.Second),
		Patterns: []string{"ads.example.com"}, Expected: "nxdomain",
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if _, err := raw.Write(req); err != nil {
		t.Fatalf("send one datagram from an unbound socket: %v", err)
	}

	// The resolver is still serving: a real probe is answered, from the same process and the same
	// socket the unnamed datagram arrived on.
	got, err := client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	if err != nil {
		t.Fatalf("the resolver stopped answering after one datagram from an unbound peer: %v", err)
	}
	if len(got) != 1 || got[0].Generation != 3 {
		t.Fatalf("observation after the unnamed datagram = %+v, want the stub's answer", got)
	}

	c := server.Counters()
	if c.Unbound == 0 {
		t.Fatalf("counters = %+v, want the unnamed datagram counted: a drop nobody can read is a "+
			"packet an operator cannot see", c)
	}
	if c.Answered != 1 || c.Failed < 1 {
		t.Fatalf("counters = %+v, want one answered probe and the unnamed datagram counted as failed", c)
	}
}

// TestSockaddrOfRefusesWhatTheKernelCannotAnswer is the guard, on its own. This conversion is the
// one place a datagram's destination is decided, so the two absences it must refuse are tested
// directly rather than only through a serving loop that has its own copy of the same test: an
// address of nil (the kernel can report a SOCK_DGRAM sender with no name as no address at all) and
// a name of "" (a SockaddrUnix with an empty name is not "the empty path" — it is a destination the
// kernel refuses with EINVAL). Removing either half of the guard turns one of these into a
// successful conversion, which is how this test fails when the guard goes away.
func TestSockaddrOfRefusesWhatTheKernelCannotAnswer(t *testing.T) {
	if to, err := sockaddrOf(nil); err == nil {
		t.Fatalf("sockaddrOf(nil) = %+v, want an error: there is no destination to build", to)
	}
	if to, err := sockaddrOf(&net.UnixAddr{Name: "", Net: "unixgram"}); err == nil {
		t.Fatalf("sockaddrOf(empty name) = %+v, want an error: the kernel refuses an empty "+
			"destination with EINVAL, which is a failure on another goroutine and not a counted "+
			"drop on this one", to)
	}
	// The complement: a named peer converts, and an abstract address is NUL-prefixed on the wire.
	// A guard that refused these would refuse every real caller.
	to, err := sockaddrOf(&net.UnixAddr{Name: "@/run/aegis/.rq-1", Net: "unixgram"})
	if err != nil {
		t.Fatalf("sockaddrOf(abstract name) = %v, want it to convert", err)
	}
	if len(to.Name) == 0 || to.Name[0] != 0 {
		t.Fatalf("abstract address converted to %q, want a NUL-prefixed name", to.Name)
	}
	if to, err := sockaddrOf(&net.UnixAddr{Name: "/run/aegis/v.sock", Net: "unixgram"}); err != nil ||
		to.Name != "/run/aegis/v.sock" {
		t.Fatalf("sockaddrOf(named peer) = %+v, %v, want the name unchanged", to, err)
	}
}

// TestADatagramWithNoReturnAddressIsUnboundAndFailed is the counters' documented invariant, and it
// is driven at the layer that can violate it with one datagram: serve itself, with no socket and no
// loop. Unbound is a subset of Failed — an operator reading `unbound=1 failed=0` would be looking at
// a failure the failure counter never saw, and the sum `failed - (oversized+malformed+unbound)`,
// which is supposed to be "well-formed requests the engine refused", would go negative. The old
// shape of this code could produce exactly that: send converted the peer's address a second time
// and counted the absence under unbound alone. Now this test fails if unbound ever lands without
// failed, and it fails if the guard stops treating a nameless peer as a drop at all.
func TestADatagramWithNoReturnAddressIsUnboundAndFailed(t *testing.T) {
	for _, tc := range []struct {
		name string
		from *net.UnixAddr
	}{
		{"nil address", nil},
		{"named nothing", &net.UnixAddr{Name: "", Net: "unixgram"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A server with no socket: the unbound path must count and return before anything
			// touches conn, raw or the rule table. The datagram is deliberately not a record, so
			// that a guard that let a nameless peer through would be counted as malformed and
			// this test would say so in numbers instead of panicking on a nil raw conn.
			s := &Server{path: "verify.sock", view: &stubTable{}}
			s.serve([]byte("{not a record\n"), tc.from)
			c := s.Counters()
			if c.Answered != 0 || c.Dropped != 0 {
				t.Fatalf("counters = %+v, want no answer and no dropped answer for a datagram that "+
					"has no destination", c)
			}
			if c.Unbound != 1 {
				t.Fatalf("unbound = %d, want 1: a datagram with no return address is what the "+
					"counter names (counters %+v)", c.Unbound, c)
			}
			if c.Failed != 1 {
				t.Fatalf("unbound = %d beside failed = %d: unbound is documented as a subset of "+
					"Failed, so the same datagram has to move both (counters %+v)",
					c.Unbound, c.Failed, c)
			}
			if c.Oversized+c.Malformed > c.Failed {
				t.Fatalf("counters = %+v: the named subsets exceed Failed", c)
			}
		})
	}
}

// TestAnswerThatForgetsThePolicyIsRefusedNotStamped pins the correlation rule. A peer that echoes the
// right id but answers about some other name used to have its verdict read as this policy's
// observation — including the generation, which the management plane then stamped on the row.
// Correlation by id is not correlation: the answer has to be bound to the question. What this test
// holds is that narrow claim and no more — an answer about another question is refused rather than
// read as this policy's observation. It is not an authentication test and cannot be: a peer that
// owns the socket and was asked this question may still answer it with any verdict and any
// generation, and nothing on this wire can tell that from the truth.
func TestAnswerThatForgetsThePolicyIsRefusedNotStamped(t *testing.T) {
	t.Chdir(t.TempDir())
	conn, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, MaxRecord+1)
		n, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		req, err := decodeRequest(buf[:n])
		if err != nil {
			return
		}
		forged, err := encodeResponse(Response{ID: req.ID, Digest: req.Digest, Probes: []Probe{{
			Pattern: "some.other.name.example", Expected: "nxdomain", Observed: "nxdomain",
			OK: true, Rcode: 3, Generation: 7,
		}}})
		if err != nil {
			return
		}
		_, _ = conn.WriteToUnix(forged, from)
	}()

	client, err := NewClient("verify.sock", 200*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	got, err := client.Verify(context.Background(), []string{"probe.blocked.synthetic.test."}, policy.ActionNXDomain)
	if err == nil {
		t.Fatalf("a reply naming some.other.name.example was read as an observation of "+
			"probe.blocked.synthetic.test.: %+v", got)
	}
	if len(got) != 0 {
		t.Fatalf("observation = %+v, want none: the answer was not about this request", got)
	}
	if !Is(err, FaultMalformed) {
		t.Fatalf("fault = %v, want malformed: an answer arrived and could not be used", err)
	}
	if !strings.Contains(err.Error(), "did not ask about") {
		t.Fatalf("err = %q, want it to say the pattern was not asked about", err)
	}
	if client.Dropped() != 1 {
		t.Fatalf("dropped = %d, want 1: the forged answer has to be countable", client.Dropped())
	}
}

// TestAnswerEchoingAnotherQuestionIsDropped: the digest is the identity of the question. An answer
// with this request's id and another question's digest is not this call's observation, and it is
// dropped without a verdict being read from it.
func TestAnswerEchoingAnotherQuestionIsDropped(t *testing.T) {
	t.Chdir(t.TempDir())
	conn, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, MaxRecord+1)
		n, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		req, err := decodeRequest(buf[:n])
		if err != nil {
			return
		}
		other := req
		other.Patterns = []string{"different.example"}
		wrong, err := encodeResponse(Response{ID: req.ID, Digest: other.digest(), Probes: []Probe{{
			Pattern: "probe.blocked.synthetic.test.", Expected: "nxdomain", Observed: "nxdomain",
			OK: true, Rcode: 3, Generation: 7,
		}}})
		if err != nil {
			return
		}
		_, _ = conn.WriteToUnix(wrong, from)
	}()

	client, err := NewClient("verify.sock", 150*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	got, err := client.Verify(context.Background(), []string{"probe.blocked.synthetic.test."}, policy.ActionNXDomain)
	if err == nil {
		t.Fatalf("a reply echoing another question's digest was read as an observation: %+v", got)
	}
	if client.Dropped() != 1 || client.Failed() != 0 {
		t.Fatalf("counters = dropped %d failed %d, want 1/0: the answer arrived and was unusable, "+
			"which is one fact and not two", client.Dropped(), client.Failed())
	}
}

// TestAnswerMissingARequestedPatternIsDropped: a request for two patterns answered with one is not
// an answer to that request, even if the one it carries is right.
func TestAnswerMissingARequestedPatternIsDropped(t *testing.T) {
	t.Chdir(t.TempDir())
	conn, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, MaxRecord+1)
		n, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		req, err := decodeRequest(buf[:n])
		if err != nil {
			return
		}
		partial, err := encodeResponse(Response{ID: req.ID, Digest: req.Digest, Probes: []Probe{{
			Pattern: "one.example", Expected: "nxdomain", Observed: "nxdomain", OK: true, Rcode: 3, Generation: 4,
		}}})
		if err != nil {
			return
		}
		_, _ = conn.WriteToUnix(partial, from)
	}()

	client, err := NewClient("verify.sock", 150*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.Verify(context.Background(), []string{"one.example", "two.example"}, policy.ActionNXDomain)
	if err == nil {
		t.Fatal("a reply carrying one of two requested patterns was read as an answer")
	}
	if !strings.Contains(err.Error(), "2 requested pattern") {
		t.Fatalf("err = %q, want it to name the size mismatch", err)
	}
	if client.Dropped() != 1 || client.Failed() != 0 {
		t.Fatalf("counters = dropped %d failed %d, want 1/0", client.Dropped(), client.Failed())
	}
}

// TestGarbageAnswerIsDroppedNotRead: a reply this build cannot parse is not a verdict. It is counted
// as dropped and the client keeps waiting, so a broken peer reads as a broken peer.
func TestGarbageAnswerIsDroppedNotRead(t *testing.T) {
	t.Chdir(t.TempDir())
	conn, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, MaxRecord+1)
		_, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		_, _ = conn.WriteToUnix([]byte("{not a record\n"), from)
	}()
	client, err := NewClient("verify.sock", 200*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	if _, err := client.Verify(context.Background(), []string{"a.example"}, policy.ActionAllow); err == nil {
		t.Fatal("a garbage answer was read as an observation")
	}
	if client.Dropped() != 1 {
		t.Fatalf("dropped = %d, want the unreadable answer counted", client.Dropped())
	}
	// The exclusivity the counters promise: an answer arrived, so the request counts under Dropped
	// and not also under Failed. One probe is one fact.
	if client.Failed() != 0 {
		t.Fatalf("failed = %d beside dropped = %d: one probe moved both counters, so an operator "+
			"reading either number cannot tell which happened", client.Failed(), client.Dropped())
	}
	// And the third: an answer that arrived and was unusable is not an observation either. This is
	// the assertion that makes the published trio a partition rather than two losses and a guess.
	if client.Answered() != 0 {
		t.Fatalf("answered = %d beside dropped = %d: an unusable answer was counted as an observation",
			client.Answered(), client.Dropped())
	}
}

// TestFullCallerQueueDropsTheReplyNotTheResolver is the asymmetry that matters at this end. The
// caller stops reading, so its queue fills and the resolver cannot hand the answer back; the
// resolver must count the loss and keep serving rather than block, because a blocked serving loop is
// a resolver that stops answering probes for everyone else.
//
// The kernel charges a queued datagram to the SENDING socket until the receiver frees it, so a caller
// that never reads makes this resolver's own sends fail for every caller. That is a property of
// AF_UNIX SOCK_DGRAM, not of this code, and it degrades the verification channel only — the answer
// path shares no socket, queue or lock with it. What this test holds is that the degradation is
// counted and that service resumes the moment the wedged caller goes away, which is what
// "recoverable and visible" has to mean.
func TestFullCallerQueueDropsTheReplyNotTheResolver(t *testing.T) {
	table := &stubTable{results: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		OK: true, Rcode: 3, Generation: 1,
	}}}
	server, _ := socketPair(t, table)

	// A caller that binds, sends, and never reads: its queue is what fills. It binds beside the
	// server's socket, in the directory socketPair already made current.
	deaf, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: "deaf.sock", Net: "unixgram"})
	if err != nil {
		t.Fatalf("bind deaf caller: %v", err)
	}
	t.Cleanup(func() { _ = deaf.Close() })
	if raw, err := deaf.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			// A small queue so the test fills it in milliseconds rather than in megabytes.
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2048)
		})
	}
	to := &net.UnixAddr{Name: server.path, Net: "unixgram"}
	for i := 0; i < 2000; i++ {
		req, err := encodeRequest(&Request{
			ID: fmt.Sprintf("flood-%d", i), Deadline: time.Now().Add(5 * time.Second),
			Patterns: []string{"ads.example.com"}, Expected: "nxdomain",
		})
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		_, _ = deaf.WriteToUnix(req, to) // a full server queue is this test's own noise
	}

	deadline := time.Now().Add(3 * time.Second)
	for server.Counters().Dropped == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	flooded := server.Counters()
	if flooded.Dropped == 0 {
		t.Fatalf("no reply was lost with a caller that never reads: counters %+v. Either the reply "+
			"is not non-blocking, or the drop is not counted", flooded)
	}

	// While that caller is wedged the loop keeps reading and counting instead of blocking: a probe
	// sent now is taken off the socket, which is what proves the loop is still turning.
	witness, err := NewClient(server.path, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	_, _ = witness.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	_ = witness.Close()
	if after := server.Counters(); after.Answered+after.Dropped <= flooded.Answered+flooded.Dropped {
		t.Fatalf("the serving loop stopped taking requests while a caller was not reading: %+v then %+v",
			flooded, after)
	}

	// The wedged caller goes away (its process died, its socket is closed). Service resumes: the
	// channel degrades visibly and recovers without a restart.
	if err := deaf.Close(); err != nil {
		t.Fatalf("close deaf caller: %v", err)
	}
	recovered, err := NewClient(server.path, 2*time.Second, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = recovered.Close() })
	deadline = time.Now().Add(3 * time.Second)
	for {
		_, err := recovered.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a probe after the wedged caller went away was never answered: %v (counters %+v)",
				err, server.Counters())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAClientThatCannotBindStillReportsTheEngineUnreachable: the management plane may start with a
// runtime directory it cannot use — a container whose volume is not mounted yet, a host where /run
// belongs to someone else. It must still start, and its probes must say the engine could not be
// reached rather than returning an empty observation or nothing at all.
func TestAClientThatCannotBindStillReportsTheEngineUnreachable(t *testing.T) {
	dir := t.TempDir()
	notADir := dir + "/state"
	if err := os.WriteFile(notADir, []byte("a file where the socket's directory should be"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	client, err := NewClient(notADir+"/v.sock", 100*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("NewClient refused to construct an unbound client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if client.Bound() {
		t.Fatalf("Bound() = true with no writable directory")
	}
	_, err = client.Verify(context.Background(), []string{"ads.example.com"}, policy.ActionNXDomain)
	if err == nil {
		t.Fatalf("Verify succeeded with no usable socket")
	}
	var vErr *Error
	if !errors.As(err, &vErr) || vErr.Fault != FaultUnreachable {
		t.Fatalf("err = %v, want a FaultUnreachable naming what could not be opened", err)
	}
	if !strings.Contains(err.Error(), notADir) {
		t.Fatalf("err = %q, want it to name the socket it could not reach", err)
	}
	if client.Failed() != 1 || client.Dropped() != 0 {
		t.Fatalf("counters = failed %d dropped %d, want 1/0: an unreachable engine is a failure, not a dropped answer",
			client.Failed(), client.Dropped())
	}
}
