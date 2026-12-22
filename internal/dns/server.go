package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// SetSource supplies the compiled set the query path evaluates. It is a function
// rather than a pointer so the server always reads the current generation from
// whichever holder the wiring chose (today: *Loader.Current).
//
// A nil return means "nothing enforceable is loaded". What the accept path does in
// that state is contract D13 and is deliberately NOT decided here: the branch exists
// once (see Server.handle) and is not covered by an acceptance test: the ordering
// lands. Everything else — the transport, EDNS0, the in-flight bound, the TC retry —
// behaves identically either way.
type SetSource func() *policy.CompiledSet

// Exchanger forwards one allowed query to an upstream and returns the response.
// It exists so the server does not own upstream policy: routing and the connection
// pool land in their own slab, and the tests supply a stub.
//
// tag is the client tag the listener resolved from the source address (D38(b)): the
// same value the policy evaluator saw, so a scoped route and a scoped rule cannot
// disagree about which client asked. An Exchanger that does not route by tag ignores it.
type Exchanger interface {
	// Exchange sends req and returns the reply. A UDP request that comes back
	// truncated must be retried over TCP by the implementation or by the caller — this
	// server retries once, because that is where the wire format is known.
	Exchange(ctx context.Context, req *mdns.Msg, proto Protocol, tag string) (*mdns.Msg, string, error)
}

// ServerOptions are the transport's fixed bounds. Every one of them maps to a
// counter (architecture §5).
type ServerOptions struct {
	// Addr is host:port to listen on, e.g. ":5353".
	Addr string
	// Protocol selects the listener: ProtoUDP, ProtoTCP or both (zero value = both).
	Protocol Protocol
	// UDPSize is the EDNS0 buffer the server advertises and the maximum it will
	// send over UDP (ADR-0001 gap 5 requires this to be set explicitly).
	UDPSize uint16
	// ReadTimeout/WriteTimeout bound one query's I/O.
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	// MaxInflight is the semaphore size; overflow is shed, never queued.
	MaxInflight int
	// MaxTCPQueries is how many queries one TCP connection may carry before the
	// server closes it (miekg's recycle bound, set explicitly).
	MaxTCPQueries int
	// Cache is the answer cache. Nil disables caching.
	Cache *Cache
	// ClientResolve resolves a source address to the client it belongs to — the binding's
	// tag and its id, from one walk over one table, so the two fields cannot come from
	// different revisions of the client list. Nil means no identity is configured, and every query
	// carries the empty tag and the empty id. It is swapped on reload through
	// SetClientResolve, so the index it closes over is replaced wholesale rather than
	// mutated.
	ClientResolve ClientResolveFunc
	// LoadState reports the pre-publication state so the answer path can refuse
	// (SERVFAIL) when policy exists but is not in force, instead of answering NOERROR
	// as if nothing were blocked (D24(a)). Nil means "unknown": allow-on-nil, which is
	// what a nil set has always meant.
	LoadState func() LoadState
}

// Protocol identifies how a question arrived.
type Protocol uint8

const (
	// ProtoUDP is a datagram listener.
	ProtoUDP Protocol = iota + 1
	// ProtoTCP is a stream listener.
	ProtoTCP
)

// String returns the documented wire value.
func (p Protocol) String() string {
	switch p {
	case ProtoUDP:
		return "udp"
	case ProtoTCP:
		return "tcp"
	default:
		return "unknown"
	}
}

// Server is the data plane's packet surface.
type Server struct {
	opts          ServerOptions
	sets          SetSource
	ex            Exchanger
	sink          EventSink
	loadState     func() LoadState
	clientResolve atomic.Pointer[ClientResolveFunc]
	udpSrv        *mdns.Server
	tcpSrv        *mdns.Server
	cache         atomic.Pointer[Cache]

	// bypassPolicy records that this server runs with no compiled set in the path.
	// It exists for the criterion-9 baseline harness only (M1 9(i): "the forwarding
	// path with no compiled set loaded and Evaluate bypassed"); nothing in production
	// sets it, and it is unexported so nothing outside this package can.
	bypassPolicy bool

	inflight atomic.Int64
	// shed, tcpRetries and unbound are MONOTONE for the process lifetime: none is ever
	// reset, by a reload, a config swap or a snapshot publication. A rate is a
	// difference of two readings; do not add a reset here.
	shed        atomic.Uint64
	tcpRetries  atomic.Uint64
	unbound     atomic.Uint64
	routeMisses atomic.Uint64

	mu sync.Mutex
	// closing is set by the first Shutdown and never cleared: it elects the one caller that
	// drains, and nothing else reads it. Later callers wait on shutdownDone instead of
	// draining a second time, because two drains over one pair of listeners is the race this
	// exists to prevent.
	closing bool
	// shutdownDone is closed by the draining caller AFTER its drain returns, on every path.
	// shutdownErr is written once, before that close, and read only after it.
	//
	// The pair is what makes "a second caller is safe" mean what a reader assumes: it waits
	// for the drain and reports the drain's outcome. nil from Shutdown must mean DONE, never
	// "someone else is doing it" — D28(a) turns this return value into an exit status, and a
	// caller that exits on nil while the first is still draining would cut the drain short and
	// report success for a stop that has not happened.
	shutdownDone chan struct{}
	shutdownErr  error
}

// NewServer validates options and builds the listeners. It does not start them.
func NewServer(opts ServerOptions, sets SetSource, ex Exchanger, sink EventSink) (*Server, error) {
	switch {
	case opts.Addr == "":
		return nil, errors.New("dns: listen address is required")
	case sets == nil:
		return nil, errors.New("dns: a set source is required")
	case ex == nil:
		return nil, errors.New("dns: an exchanger is required")
	case opts.MaxInflight < 1:
		return nil, fmt.Errorf("dns: max_inflight must be >= 1, got %d", opts.MaxInflight)
	case opts.UDPSize < 512 || opts.UDPSize > 4096:
		return nil, fmt.Errorf("dns: udp_size must be in [512, 4096], got %d", opts.UDPSize)
	}
	// Protocol zero means both transports on the same port, which is what a
	// resolver must offer: clients fall back to TCP for truncated answers.
	if opts.ReadTimeout <= 0 {
		opts.ReadTimeout = 2 * time.Second
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = 2 * time.Second
	}
	if opts.MaxTCPQueries <= 0 {
		opts.MaxTCPQueries = 128
	}
	s := &Server{opts: opts, sets: sets, ex: ex, sink: sink, loadState: opts.LoadState,
		shutdownDone: make(chan struct{})}
	s.cache.Store(opts.Cache)
	s.SetClientResolve(opts.ClientResolve)

	return s, nil
}

// SetClientResolve installs the resolver used for subsequent queries, or nil to drop
// identity. A reload builds a fresh *ClientIndex and swaps its Resolve in here, so a
// query either sees the old index or the new one and never a half-built table — and the
// tag and the id it records always come from that one table.
func (s *Server) SetClientResolve(fn ClientResolveFunc) {
	if fn == nil {
		s.clientResolve.Store(nil)
		return
	}
	s.clientResolve.Store(&fn)
}

// Cache exposes the answer cache currently in force, or nil.
func (s *Server) Cache() *Cache { return s.cache.Load() }

// SetCache swaps the answer cache, which is how a SIGHUP applies cache bounds and TTLs
// without a restart (D25(a)). A nil cache disables caching.
func (s *Server) SetCache(c *Cache) { s.cache.Store(c) }

// Inflight reports how many queries are being served right now.
func (s *Server) Inflight() int { return int(s.inflight.Load()) }

// Shed reports how many queries were refused because the in-flight bound was full.
// It is the source of aegis_inflight_shed_total.
func (s *Server) Shed() uint64 { return s.shed.Load() }

// TCPRetries reports how many truncation fallbacks were attempted: queries whose UDP
// answer came back with TC set and were re-asked over TCP. Monotone; never reset.
func (s *Server) TCPRetries() uint64 { return s.tcpRetries.Load() }

// Unbound reports how many queries came from a source address that matched no
// clients[] binding (D44). Monotone; never reset.
func (s *Server) Unbound() uint64 { return s.unbound.Load() }

// RouteMisses reports how many tagged queries the route table could not answer — SERVFAIL
// with no upstream reached (D50). Monotone; never reset.
func (s *Server) RouteMisses() uint64 { return s.routeMisses.Load() }

// Start binds every configured listener and begins serving, returning the bound
// addresses. Protocol zero (or a zero-valued option struct) starts both UDP and TCP
// on the same port, which is the only way a client can fall back to TCP.
func (s *Server) Start(ctx context.Context) ([]net.Addr, error) {
	wantUDP := s.opts.Protocol == 0 || s.opts.Protocol == ProtoUDP
	wantTCP := s.opts.Protocol == 0 || s.opts.Protocol == ProtoTCP

	// A :0 request is resolved from the UDP bind and reused for TCP, so both
	// transports share a port. That pairing can lose a race with another process
	// taking the same TCP port in the window between the two binds; retry the pair
	// rather than fail the listener.
	attempts := 1
	if strings.HasSuffix(s.opts.Addr, ":0") {
		attempts = 5
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		addrs, err := s.bind(ctx, wantUDP, wantTCP)
		if err == nil {
			return addrs, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// bind performs one UDP/TCP pairing attempt on the configured address.
func (s *Server) bind(ctx context.Context, wantUDP, wantTCP bool) ([]net.Addr, error) {
	addr := s.opts.Addr
	var addrs []net.Addr
	var udp *mdns.Server

	if wantUDP {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, fmt.Errorf("dns: listening udp %s: %w", addr, err)
		}
		addr = pc.LocalAddr().String()
		addrs = append(addrs, pc.LocalAddr())
		// The goroutine closes over the LOCAL, never the field: the field is published under
		// s.mu for Shutdown to read, and a goroutine that dereferenced it would race with the
		// clearing a later attempt does on this path.
		udp := s.newUDPServer(pc)
		s.mu.Lock()
		s.udpSrv = udp
		s.mu.Unlock()
		go func() { _ = udp.ActivateAndServe() }()
	}

	if wantTCP {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			if wantUDP && udp != nil {
				_ = udp.ShutdownContext(context.WithoutCancel(ctx))
				s.mu.Lock()
				s.udpSrv = nil
				s.mu.Unlock()
			}
			return nil, fmt.Errorf("dns: listening tcp %s: %w", addr, err)
		}
		addrs = append(addrs, ln.Addr())
		tcp := s.newTCPServer(ln)
		s.mu.Lock()
		s.tcpSrv = tcp
		s.mu.Unlock()
		go func() { _ = tcp.ActivateAndServe() }()
	}
	return addrs, nil
}

// ListenAndServe starts every configured listener and blocks until ctx is done or a
// listener fails.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if _, err := s.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	return s.Shutdown(context.WithoutCancel(ctx))
}

// newUDPServer builds the datagram listener over an already-bound connection.
func (s *Server) newUDPServer(pc net.PacketConn) *mdns.Server {
	mux := mdns.NewServeMux()
	mux.HandleFunc(".", s.handle)
	return &mdns.Server{
		PacketConn:    pc,
		Handler:       mux,
		UDPSize:       int(s.opts.UDPSize),
		ReadTimeout:   s.opts.ReadTimeout,
		WriteTimeout:  s.opts.WriteTimeout,
		MaxTCPQueries: s.opts.MaxTCPQueries,
	}
}

// newTCPServer builds the stream listener over an already-bound listener.
func (s *Server) newTCPServer(ln net.Listener) *mdns.Server {
	mux := mdns.NewServeMux()
	mux.HandleFunc(".", s.handle)
	return &mdns.Server{
		Listener:      ln,
		Handler:       mux,
		ReadTimeout:   s.opts.ReadTimeout,
		WriteTimeout:  s.opts.WriteTimeout,
		MaxTCPQueries: s.opts.MaxTCPQueries,
	}
}

// Shutdown stops accepting new queries and waits for in-flight ones to drain.
func (s *Server) Shutdown(ctx context.Context) (err error) {
	s.mu.Lock()
	if s.closing {
		// Not the first caller: wait for the drain that is already running, or give up on our
		// own deadline. Returning the first caller's error is the point — see the field
		// comment: nil has to mean done.
		done := s.shutdownDone
		s.mu.Unlock()
		select {
		case <-done:
			s.mu.Lock()
			waitErr := s.shutdownErr
			s.mu.Unlock()
			return waitErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.closing = true
	udp, tcp := s.udpSrv, s.tcpSrv
	s.mu.Unlock()

	// The first caller records its outcome and only then closes the door: in that order, so a
	// waiter that wakes has something to read. A defer rather than a tail statement because a
	// panic in the drain must not leave waiters blocked forever.
	defer func() {
		s.mu.Lock()
		s.shutdownErr = err
		s.mu.Unlock()
		close(s.shutdownDone)
	}()

	var errs []error
	stop := func(srv *mdns.Server) {
		if srv == nil {
			return
		}
		// A listener that was never started has nothing to drain; miekg reports that
		// as "server not started" and it is not an error here.
		if err := srv.ShutdownContext(ctx); err != nil && !strings.Contains(err.Error(), "not started") {
			errs = append(errs, err)
		}
	}
	stop(udp)
	stop(tcp)

	// D29(a): when the drain deadline passes, the listener and its sockets are closed
	// rather than left hanging — the clients holding those exchanges are not going to be
	// answered, and an open socket would let them wait indefinitely.
	//
	// This is a second release, not the only one: miekg's ShutdownContext closes the
	// Listener before it waits and the PacketConn before it returns, on the clean path as
	// well as the overrun one, so deleting this block alone leaves
	// TestShutdownReleasesListeningSockets passing. It stays because the property an
	// operator depends on — the port rebinds after an overrun — must not rest on a
	// dependency's shutdown order. That test is the evidence: it fails on both transports
	// when neither this block nor the library closes.
	if ctx.Err() != nil {
		if udp != nil && udp.PacketConn != nil {
			_ = udp.PacketConn.Close()
		}
		if tcp != nil && tcp.Listener != nil {
			_ = tcp.Listener.Close()
		}
	}
	return errors.Join(errs...)
}
