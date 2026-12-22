package verify

// The management plane's end: ask the resolver's live rule table what it observes, with a deadline,
// and report a typed failure when there is nothing to ask.
//
// This end is the reason the channel is request/response. A probe is a caller that has already
// agreed to wait — an agent asked a question and is holding the answer open — so waiting is
// correct here and forbidden at the other end of the same socket pair. Every request carries a
// deadline computed from this caller's own timeout, clamped by whatever deadline its caller set;
// every answer must carry the request's id before it is read as the answer.
//
// Nothing here caches. Each Verify is one datagram out and one in, because verified_blocking names
// one probe at one time against one generation: an answer kept from an earlier probe would let a
// policy read as verified after the generation moved, which is the one thing a verification channel
// must not do.
//
// The client owns one bound socket for the process and serialises requests on it. A bound address
// is required (an unbound caller gets an abstract one and a reply no one can name in a log); one
// socket rather than one per request keeps the runtime volume free of a file per probe.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// DefaultTimeout is how long one probe may take when the caller configures nothing: long enough for
// a resolver under load to answer, short enough that an absent resolver is reported inside a
// management request rather than hanging it.
const DefaultTimeout = 2 * time.Second

// clientSeq makes each client in a process bind a distinct socket name, so a test with two clients
// and a process that restarts a client do not collide.
var clientSeq atomic.Uint64

// Client asks one resolver's verification socket.
type Client struct {
	path  string
	local string
	conn  *net.UnixConn
	log   *slog.Logger

	// mu serialises request/response on the one socket: a datagram carries no conversation id
	// beyond the record's own, so two probes in flight at once would have to sort each other's
	// answers out. A management-plane probe waits behind another one; it does not multiplex.
	mu      sync.Mutex
	timeout time.Duration
	seq     atomic.Uint64

	// bindErr is why this process could not open its own end of the channel, if it could not.
	// It is not fatal at construction: a management plane whose runtime directory is missing must
	// still start and still answer its API, and a probe is then reported as unable to reach the
	// engine rather than as an empty answer.
	bindErr error

	answered atomic.Uint64 // requests that produced an observation
	failed   atomic.Uint64 // requests that produced no observation
	dropped  atomic.Uint64 // answers that arrived and could not be used
	lastNote atomic.Int64  // unix nanos of the last warning
}

// NewClient binds this process's end of the channel. It does not require the resolver to be
// running: an unbound verification socket is a per-request failure (FaultUnreachable), because a
// management plane whose resolver is restarting must still start and still answer its API.
//
// Nor does it require this process's own runtime directory to be usable. A bind failure here is
// remembered and reported per probe, for the same reason the resolver keeps resolving when its
// socket cannot open: a channel between two processes must not decide whether either of them runs.
func NewClient(path string, timeout time.Duration, log *slog.Logger) (*Client, error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	c := &Client{path: path, log: log, timeout: timeout}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return c.unbound(fmt.Errorf("verify: create %s: %w", dir, err)), nil
		}
	}
	local := unixgram.RequesterName(path, os.Getpid(), clientSeq.Add(1))
	if len(local) > unixgram.MaxPath {
		// The answer to "does this socket path leave room for the caller's own address" is a
		// measurement, not an assumption: the config loader rejects a path that cannot, and this
		// catches a process whose pid or sequence pushed the derived name over the line anyway.
		return c.unbound(fmt.Errorf("verify: the address this process must bind beside %s is %q, "+
			"%d bytes against the kernel's %d: a probe cannot be asked from a socket that has no name",
			path, local, len(local), unixgram.MaxPath)), nil
	}
	if info, err := os.Lstat(local); err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(local) // a stale address from a crashed process with the same pid
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: local, Net: "unixgram"})
	if err != nil {
		return c.unbound(fmt.Errorf("verify: bind client socket %s: %w", local, err)), nil
	}
	c.local, c.conn = local, conn
	return c, nil
}

// unbound records why this process cannot open its end of the channel and returns the client as it
// is: probes will report the engine unreachable, which is the truth a caller can act on.
func (c *Client) unbound(err error) *Client {
	c.bindErr = err
	if c.log != nil {
		c.log.Warn("verification channel unavailable: policy probes will report the engine "+
			"unreachable until this process can open its end of the socket", "socket", c.path, "err", err)
	}
	return c
}

// Bound reports whether this process opened its own end of the channel.
func (c *Client) Bound() bool { return c.conn != nil }

// Path is the resolver socket this client asks.
func (c *Client) Path() string { return c.path }

// Answered is how many requests produced an observation the caller could use, published so that a
// reader of the stats route and a reader of this package think in the same set of names.
//
// Answered and Failed are exclusive: a request produced an observation or it did not. Failed and
// Dropped are exclusive too, and for the same reason at the other end: once anything arrived for a
// request, that request is filed as having had an answer, so it never also counts as nothing having
// been reachable - the `unusable` guard below is what keeps that true. Dropped therefore sits beside
// Answered and never beside Failed: it counts answers that arrived and could not be used, one per
// answer, so a request that discarded a stale answer and then read the honest one moves both counters.
// A request whose every answer arrived unusable is filed under Dropped alone; a request that received
// no answer at all is Failed, which is the difference the phrase "no usable answer" blurs.
func (c *Client) Answered() uint64 { return c.answered.Load() }

// Failed is how many requests produced no observation, for any reason that is not an answer: the
// engine could not be reached, the request could not be sent, no answer arrived inside the
// deadline, or the engine answered that it could not serve the request.
func (c *Client) Failed() uint64 { return c.failed.Load() }

// Dropped is how many answers arrived for a request and were discarded: a stale id, a reply that
// echoes a different request's digest, a per-pattern result set that is not the one asked for, a
// record this build cannot read, an oversized one. It is counted separately from Failed because it
// is evidence of a live engine answering badly, not of an absent one.
//
// Failed and Dropped are exclusive per request, and this is the precedence that makes them so: a
// request whose every answer arrived unusable counts under Dropped and never under Failed, while a
// request that received no answer at all - the engine unreachable, the send refused, the deadline
// passing on an empty channel - counts under Failed and adds nothing here. Dropped is the one counter
// that can accompany another, because it counts answers rather than requests: reading it beside
// Answered says an answer was there and wasted, and it never sits beside Failed.
func (c *Client) Dropped() uint64 { return c.dropped.Load() }

// Verify asks the live rule table to probe each pattern against expected.
func (c *Client) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error) {
	return c.VerifyFor(ctx, patterns, expected, "", netip.Addr{})
}

// VerifyFor asks the question the data plane would answer for a source carrying
// clientTag at source. An empty tag is the unscoped question Verify asks; a zero
// source is the question a source whose address is unknown asks, which a
// network-scoped rule does not admit. Both travel in the request (and its
// digest), so the resolver evaluates with the same MatchInput a query from that
// source at that address gets.
func (c *Client) VerifyFor(ctx context.Context, patterns []string, expected policy.Action, clientTag string, source netip.Addr) ([]dns.Verification, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(c.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	id := fmt.Sprintf("%x-%d", time.Now().UnixNano(), c.seq.Add(1))
	req := Request{ID: id, Deadline: deadline, Patterns: patterns, Expected: actionToken(expected), ClientTag: clientTag}
	if source.IsValid() {
		// The unmapped spelling is what the wire carries so both families of a
		// dual-stack resolver ask one question: the server parses and unmaps
		// again, so a mapped spelling still lands as its v4 self.
		req.SourceAddr = source.Unmap().String()
	}
	buf, err := c.encodeFor(&req)
	if err != nil {
		return nil, err
	}
	return c.exchange(&req, buf, deadline)
}

// encodeFor returns the wire form of one request. A request too large for the
// datagram is one that could not be asked: it counts under Failed with the
// fault that says why.
func (c *Client) encodeFor(req *Request) ([]byte, error) {
	buf, err := encodeRequest(req)
	if err != nil {
		c.failed.Add(1)
		return nil, &Error{Fault: FaultOversized, Path: c.path, Err: err}
	}
	return buf, nil
}

// exchange sends one encoded request and waits for the observation that answers
// it. The whole exchange holds the client's lock: two questions must never
// interleave on one socket, or the answer to one could be read as the answer to
// the other.
func (c *Client) exchange(req *Request, buf []byte, deadline time.Time) ([]dns.Verification, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// want is the digest of exactly what this request asks. Every answer must echo it, so a
	// reply that names a different question is refused before anything in it is read; the
	// resolver's own side computes it from the request it decoded, so an honest answer cannot
	// fail this without the two ends disagreeing about what was asked.
	//
	// This binds the question, not the answer. It cannot tell whether the peer told the truth
	// about the patterns that were asked: who may answer is decided by the socket's peer
	// credentials and its path's permissions, and a peer that owns the socket can report any
	// verdict and any generation for this request. What it does guarantee is that no answer is
	// ever attributed to a question that was not asked.
	want := req.digest()

	if err := c.write(buf, deadline); err != nil {
		return nil, err
	}
	return c.await(req, want, deadline)
}

// write sends the request, reporting an engine that cannot be reached the
// operator's way.
func (c *Client) write(buf []byte, deadline time.Time) error {
	if c.conn == nil {
		c.failed.Add(1)
		c.note("verification request not sent", c.bindErr)
		return &Error{Fault: FaultUnreachable, Path: c.path, Err: c.bindErr}
	}
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		c.failed.Add(1)
		return &Error{Fault: FaultUnreachable, Path: c.path, Err: err}
	}
	if _, err := c.conn.WriteToUnix(buf, &net.UnixAddr{Name: c.path, Net: "unixgram"}); err != nil {
		c.failed.Add(1)
		c.note("verification request not sent", err)
		return &Error{Fault: faultFor(err), Path: c.path, Err: err}
	}
	return nil
}

// await reads answers until one becomes this request's observation or the
// deadline passes.
//
// unusable counts the answers that arrived for this request and could not be read as its
// observation. It is what makes the two counters exclusive: once anything arrived, the
// outcome of this request is "answers arrived and were unusable" (Dropped, counted per
// answer) and never also "nothing was reachable" (Failed).
func (c *Client) await(req *Request, want string, deadline time.Time) ([]dns.Verification, error) {
	runt := make([]byte, MaxRecord+1)
	unusable := 0
	for {
		// The read deadline is re-set each pass, so a stream of stale answers cannot hold the
		// caller past the deadline it agreed to.
		if err := c.conn.SetReadDeadline(deadline); err != nil {
			if unusable > 0 {
				return nil, &Error{Fault: FaultMalformed, Path: c.path, Err: fmt.Errorf(
					"%d answer(s) arrived for this request and none was usable: %w", unusable, err)}
			}
			c.failed.Add(1)
			return nil, &Error{Fault: FaultUnreachable, Path: c.path, Err: err}
		}
		n, _, _, _, err := c.conn.ReadMsgUnix(runt, nil)
		if err != nil {
			return nil, c.readFailed(unusable, err)
		}
		out, done, err := c.observe(req, want, runt, n, unusable)
		if done {
			return out, err
		}
		unusable++
	}
}

// readFailed files a read that produced no answer. Answers that already arrived
// and were unusable leave the request filed as dropped, so its read failure
// adds no second fact; a request that read nothing counts as failed.
func (c *Client) readFailed(unusable int, err error) error {
	if unusable > 0 {
		// No counter moves here: each unusable answer was already counted as dropped.
		c.note("verification answer not received", err)
		return &Error{Fault: FaultMalformed, Path: c.path, Err: fmt.Errorf(
			"%d answer(s) arrived for this request and none was usable: %w", unusable, err)}
	}
	c.failed.Add(1)
	fault := faultFor(err)
	if isTimeout(err) {
		fault = FaultTimeout
	}
	c.note("verification answer not received", err)
	return &Error{Fault: fault, Path: c.path, Err: err}
}

// observe files one answer. done reports that the exchange is over — with its
// observation, or with the error that ended it; when done is false the answer
// was dropped and counted, and the caller keeps reading.
func (c *Client) observe(req *Request, want string, buf []byte, n int, unusable int) (out []dns.Verification, done bool, err error) {
	if n > MaxRecord {
		c.dropped.Add(1)
		return nil, false, nil
	}
	resp, err := decodeResponse(buf[:n])
	if err != nil {
		// The failure is filed as a dropped answer, not returned: Dropped is
		// where an engine answering badly is reported, and the exchange keeps
		// reading for an answer it can use.
		c.dropped.Add(1)
		return nil, false, nil //nolint:nilerr // the error is counted, not swallowed: the caller keeps reading
	}
	if resp.ID != req.ID || resp.Digest != want {
		// An answer to a probe that is no longer waiting, or one that does not echo what this
		// request asked: it is not this call's observation, and reading it as one would
		// attribute one probe's evidence to another.
		c.dropped.Add(1)
		return nil, false, nil
	}
	if resp.Error != "" {
		// The engine answered that it could not serve the request. That is a request with
		// no observation, so it counts under Failed - unless answers for it already arrived
		// and were dropped, in which case this request is already filed as dropped and one
		// probe must not be two facts.
		if unusable == 0 {
			c.failed.Add(1)
		}
		return nil, true, &Error{Fault: FaultRefused, Path: c.path, Err: fmt.Errorf("%s", resp.Error)}
	}
	if err := req.bindsTo(resp.Probes); err != nil {
		// The id and the digest matched, so a peer did answer this request — with a result
		// set that is not the one it was asked for. That is an answer that arrived and cannot
		// be used: dropped, never an observation, and never repaired. Nothing more is counted
		// here because this call ends: one answer, one counter movement.
		c.dropped.Add(1)
		c.note("verification answer does not answer the request", err)
		return nil, true, &Error{Fault: FaultMalformed, Path: c.path, Err: err}
	}
	out, err = verificationsOf(resp)
	if err != nil {
		c.dropped.Add(1)
		return nil, true, &Error{Fault: FaultMalformed, Path: c.path, Err: err}
	}
	// The one place a request becomes an observation. It is counted here rather than at the
	// caller so that a request which returns nothing usable never moves this counter.
	c.answered.Add(1)
	return out, true, nil
}

// isTimeout names the read failure that means "asked, no answer in time", which is a different
// operator fact from "there was nothing to ask".
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// note reports a failing exchange at most once per interval, so an absent resolver during a
// management-plane restart is one line rather than one per probe.
func (c *Client) note(msg string, err error) {
	if c.log == nil {
		return
	}
	now := time.Now().UnixNano()
	last := c.lastNote.Load()
	if now-last < int64(replyNoteInterval) || !c.lastNote.CompareAndSwap(last, now) {
		return
	}
	c.log.Warn(msg, "socket", c.path, "failed", c.failed.Load(), "dropped", c.dropped.Load(), "err", err)
}

// Close releases the socket and removes the address this process bound.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	if rmErr := os.Remove(c.local); rmErr != nil && !os.IsNotExist(rmErr) {
		if err == nil {
			err = rmErr
		}
	}
	return err
}
