package verify

// The resolver's end: bind the verification socket and answer one request per datagram from the
// live rule table.
//
// Availability is the whole constraint. This process's first duty is answering DNS, and a
// management plane that is blocked, slow, or gone must not be able to make a query wait. So the
// serving loop never shares a lock, a queue or a goroutine with the answer path — it holds an open
// socket and the loader's published pointer, and it does its own reading on its own goroutine.
// Sends are non-blocking (MSG_DONTWAIT): a caller whose receive queue is full loses its answer and
// the loss is counted here rather than blocking this loop, which is the asymmetry with the query
// log stated in the other direction — that end must never wait to send, this end must never wait to
// answer.
//
// A probe costs one evaluation of the compiled set in memory. Nothing here touches the network, the
// disk or a lock the packet path takes.
//
// What this end trusts, and what it does not: the socket's peer credentials and the path's
// permissions are the authority for who may answer — anyone who can open this path can put a
// datagram on it, and this process cannot tell an operator's probe from an attacker's. The digest
// (wire.go) makes an answer attributable to the question it answers and to no other; it says
// nothing about whether the answer is true. A peer that owns this socket and was asked the question
// can report any rcode, any verdict and any generation, and the management plane will stamp what it
// reported. Correlation is not authentication, and a probe's evidence is only as trustworthy as the
// process holding the socket.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// ReadGrace is how often the serving loop looks at its context, for the same reason the query log's
// receiver polls: a datagram socket has no "closed by peer" event to wait for.
const ReadGrace = 250 * time.Millisecond

// replyNoteInterval bounds how often a failing reply is reported. A caller that stops reading is
// one condition, not one line per request.
const replyNoteInterval = 10 * time.Second

// Prober is the live rule table this server answers from: the loader that already implements
// Verify. It is the same object the packet path uses, unchanged in behaviour.
type Prober interface {
	Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error)
}

// ScopedProber is a Prober that can answer the question for a client identity and a
// source address. A request that names a tag is refused when the live table cannot
// take one: answering it unscoped would report a scoped rule as allow, which is a
// false negative dressed as an observation. A request that names a source address
// is refused for the same reason when the table cannot take one.
type ScopedProber interface {
	VerifyFor(ctx context.Context, patterns []string, expected policy.Action, clientTag string, source netip.Addr) ([]dns.Verification, error)
}

func (s *Server) probe(ctx context.Context, patterns []string, expected policy.Action, clientTag string, source netip.Addr) ([]dns.Verification, error) {
	if scoped, ok := s.view.(ScopedProber); ok {
		return scoped.VerifyFor(ctx, patterns, expected, clientTag, source)
	}
	if clientTag != "" {
		return nil, errors.New("verify: this rule table cannot answer a client-scoped probe")
	}
	if source.IsValid() {
		return nil, errors.New("verify: this rule table cannot answer a network-scoped probe")
	}
	return s.view.Verify(ctx, patterns, expected)
}

// Server owns the bound socket and the counters.
type Server struct {
	conn *net.UnixConn
	raw  syscall.RawConn
	path string
	view Prober
	log  *slog.Logger

	answered  atomic.Uint64
	failed    atomic.Uint64 // requests that produced no answer, once each
	dropped   atomic.Uint64 // answers this process could not hand back to the caller
	oversized atomic.Uint64 // requests above MaxRecord (a subset of failed)
	malformed atomic.Uint64 // requests that were not a record this build can read (a subset of failed)
	unbound   atomic.Uint64 // requests that arrived with no return address (a subset of failed)
	lastNote  atomic.Int64
}

// Counters is what the resolver knows about the verification channel since start. They are
// exposed rather than only logged because "probes were dropped" and "no probe was ever asked" are
// different operator questions with the same visible answer (a policy that stays unverified).
//
// Every datagram is counted once, in Answered or in Failed, and a reply that never left moves it to
// Dropped: an answered datagram whose reply was not handed back has its Answered taken back and
// stands in Dropped alone, while a refusal whose reply never left keeps its Failed and gains a
// Dropped. So Answered plus Failed counts what the engine decided and Dropped counts what never
// reached the caller - the three do not sum to the datagrams read, and the named subsets below are
// what to subtract from Failed rather than the totals to add.
type Counters struct {
	Answered  uint64
	Failed    uint64
	Dropped   uint64
	Oversized uint64
	Malformed uint64
	Unbound   uint64
}

// Listen binds path. A bind failure is returned to the caller, which treats it as fatal: an
// operator who asked this resolver to answer probes and got none must hear about it at startup,
// not discover it from a policy that never moves.
func Listen(path string, view Prober, log *slog.Logger) (*Server, error) {
	conn, err := unixgram.Listen(path)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("verify: raw socket for %s: %w", path, err)
	}
	return &Server{conn: conn, raw: raw, path: path, view: view, log: log}, nil
}

// Counters reports the counters as of now.
func (s *Server) Counters() Counters {
	return Counters{
		Answered:  s.answered.Load(),
		Failed:    s.failed.Load(),
		Dropped:   s.dropped.Load(),
		Oversized: s.oversized.Load(),
		Malformed: s.malformed.Load(),
		Unbound:   s.unbound.Load(),
	}
}

// Run serves until ctx is cancelled. A read error that is not a shutdown is counted and the loop
// continues: one bad datagram is not a reason to stop answering the rest.
func (s *Server) Run(ctx context.Context) {
	buf := make([]byte, MaxRecord+1) // one byte over, so an oversized request is visible as n > MaxRecord
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if err := s.conn.SetReadDeadline(time.Now().Add(ReadGrace)); err != nil {
			return
		}
		n, from, err := s.conn.ReadFromUnix(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.failed.Add(1)
			s.note("verification socket read failed", "path", s.path, "err", err)
			continue
		}
		if n > MaxRecord {
			s.oversized.Add(1)
			s.failed.Add(1)
			continue
		}
		s.serve(buf[:n], from)
	}
}

// serve answers one datagram. It is synchronous on purpose: Verify is a walk of an in-memory set,
// so a queue here would add a goroutine per probe and buy nothing. The one thing that could block —
// handing the answer back — is done without waiting.
//
// Every read is treated as adversarial, because every read is: the datagram comes from whatever
// process has the socket's path, and AF_UNIX does not require it to have bound a name. A peer that
// did not bind one arrives with no return address, and there is nothing to answer — that is a drop
// with a counter, never a conversion, because the alternative is dereferencing the absence and
// taking the resolver down with one packet sent by an unprivileged local process.
//
// The peer's address is resolved once, here, before anything in the datagram is read, and the
// answer is passed to send as an address rather than as an address that might still fail to
// resolve. That is what keeps "this datagram has no destination" a single fact counted in a single
// place: unbound is incremented here and only here, always beside failed, so it stays the subset of
// Failed that Counters documents. A second conversion inside send used to be able to count the same
// absence under unbound alone, which is a number an operator cannot attribute to a failure.
func (s *Server) serve(buf []byte, from *net.UnixAddr) {
	to, err := sockaddrOf(from)
	if err != nil {
		s.unbound.Add(1)
		s.failed.Add(1)
		s.note("verification request had no return address", "path", s.path, "err", err)
		return
	}
	req, err := decodeRequest(buf)
	if err != nil {
		s.malformed.Add(1)
		s.failed.Add(1)
		return // no id to answer: a reply would be a datagram nobody can match
	}
	// The answer echoes the digest of what arrived, computed here rather than trusted from the
	// request, so a reply can only ever name the question this process actually decoded.
	digest := req.digest()
	if err := req.validate(); err != nil {
		s.malformed.Add(1)
		s.failed.Add(1)
		if req.ID != "" {
			// A refusal the caller can match to its request; an undeliverable one is counted by
			// send, not retried, because a caller that is not reading will not start now.
			_ = s.send(Response{ID: req.ID, Digest: digest, Error: err.Error()}, to)
		}
		return
	}
	expected, _ := parseAction(req.Expected) // validated above
	// validate() above already refused an unparseable source, so this parse
	// cannot fail on a request that reached this line. The error is still
	// named rather than blanked so a future edit that weakens validate() cannot
	// quietly swap in a zero source — the network-scope question would then be
	// answered for a source nobody asked about.
	source, err := parseSource(req.SourceAddr)
	if err != nil {
		s.malformed.Add(1)
		s.failed.Add(1)
		return
	}
	deadline := req.Deadline
	if !deadline.After(time.Now()) {
		s.failed.Add(1)
		_ = s.send(Response{ID: req.ID, Digest: digest, Error: "the request arrived after its deadline"}, to)
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	results, err := s.probe(ctx, req.Patterns, expected, req.ClientTag, source)
	if err != nil {
		s.failed.Add(1)
		_ = s.send(Response{ID: req.ID, Digest: digest, Error: err.Error()}, to)
		return
	}
	// The answer is counted before it is written. A reader of Counters can win the race otherwise:
	// it wakes on the datagram this reply carries, and while this goroutine waits to be scheduled
	// again it sees an answer that happened and is not counted. The readers are the package tests
	// and the resolver daemon's verification-channel-stopped line. The management stats route
	// publishes a different set: the probe client's own answers, failures and answers it could not
	// use, which is the caller's vantage on this channel and not a reading of these counters at all.
	// The window is a few instructions wide, which is why it took a full gate run to expose and
	// thirty attempts later could not be made to happen again - the fix rests on the ordering, not
	// on a reproduced failure.
	//
	// A reply that cannot be delivered is counted in dropped and the answer is taken back: that
	// datagram stands in Dropped alone, an answer that did not arrive. On the refusal paths above
	// it keeps its Failed and gains a Dropped when the refusal does not leave - two facts about one
	// datagram, which is why the totals are read against the taxonomy above rather than summed.
	s.answered.Add(1)
	if err := s.send(Response{ID: req.ID, Digest: digest, Probes: probesOf(results)}, to); err != nil {
		addSigned(&s.answered, -1)
	}
}

// addSigned applies a signed delta to a counter that only counts up, because the answer has to be
// counted before the write is attempted and uncounted when the write fails, and atomic.Uint64 has
// no subtract.
func addSigned(u *atomic.Uint64, delta int64) {
	u.Add(uint64(delta))
}

// send hands one response back without waiting, to an address serve has already resolved. A full
// caller queue (EAGAIN), a caller that has gone away (ECONNREFUSED/ENOENT) and an oversized response
// are all the same outcome for this loop: the answer was not delivered, it is counted, and the loop
// moves on to the next request. Nothing here can decide a datagram has no destination — that
// decision is serve's, made once, before the request was read.
func (s *Server) send(resp Response, to *syscall.SockaddrUnix) error {
	buf, err := encodeResponse(resp)
	if err != nil {
		s.dropped.Add(1)
		s.note("verification response not handed back", "path", s.path, "err", err)
		return err
	}
	var sendErr error
	if err := s.raw.Control(func(fd uintptr) {
		sendErr = syscall.Sendto(int(fd), buf, syscall.MSG_DONTWAIT, to)
	}); err != nil {
		s.dropped.Add(1)
		return err
	}
	if sendErr != nil {
		s.dropped.Add(1)
		s.note("verification response not handed back", "path", s.path, "err", sendErr)
		return sendErr
	}
	return nil
}

// sockaddrOf turns the address a datagram arrived from into the one it can be answered at. The
// net package keeps its own conversion unexported, and the answer must go back through Sendto rather
// than a conn-wide write: a write would take the connection's deadline with it and could stall the
// serving loop on a caller that stopped reading, which is exactly what this channel must not do.
//
// It returns an error rather than a zero address when there is no name: an unbound sender has no
// address to be answered, and a SockaddrUnix with an empty name is not "the empty path", it is a
// destination the kernel refuses. Handing one back would move the failure from a counted drop on
// this goroutine to an EINVAL on the next, for a request nothing can be done about anyway.
func sockaddrOf(a *net.UnixAddr) (*syscall.SockaddrUnix, error) {
	if a == nil || a.Name == "" {
		return nil, errors.New("verify: the datagram carried no return address")
	}
	name := a.Name
	if strings.HasPrefix(name, "@") {
		// Abstract addresses are NUL-prefixed on the wire; Go prints them with an "@".
		name = "\x00" + strings.TrimPrefix(name, "@")
	}
	return &syscall.SockaddrUnix{Name: name}, nil
}

// note reports a failing reply at most once per interval, so a caller that stopped reading is one
// line rather than one per probe — and so the counter is on the line that says why.
func (s *Server) note(msg string, args ...any) {
	if s.log == nil {
		return
	}
	now := time.Now().UnixNano()
	last := s.lastNote.Load()
	if now-last < int64(replyNoteInterval) || !s.lastNote.CompareAndSwap(last, now) {
		return
	}
	args = append(args, "answered", s.answered.Load(), "failed", s.failed.Load(), "dropped", s.dropped.Load())
	s.log.Warn(msg, args...)
}

// Close stops serving and removes the socket file this process created. The removal is what makes
// the next start's stale-socket path a recovery rather than a routine step.
func (s *Server) Close() error {
	err := s.conn.Close()
	if rmErr := os.Remove(s.path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		if err == nil {
			err = rmErr
		}
	}
	return err
}
