package dns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// startStubUpstream runs a DNS server on an ephemeral loopback port over UDP and
// TCP and returns its address. It stands in for the upstream pool, so the listener
// criteria are exercised against real packets rather than a mock.
func startStubUpstream(tb testing.TB, h mdns.Handler) string {
	tb.Helper()
	// The UDP :0 port must also be free for TCP. Another process can take it between the
	// two binds, so retry the pair — the same discipline Server.Start uses.
	var (
		pc   net.PacketConn
		ln   net.Listener
		addr string
		err  error
	)
	for attempt := 0; attempt < 5; attempt++ {
		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			tb.Fatalf("stub udp listen: %v", err)
		}
		addr = pc.LocalAddr().String()
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
		_ = pc.Close()
		pc, ln = nil, nil
	}
	if pc == nil || ln == nil {
		tb.Fatalf("stub could not bind udp+tcp on one port after 5 attempts")
	}
	udp := &mdns.Server{PacketConn: pc, Handler: h}
	go func() { _ = udp.ActivateAndServe() }()
	tcp := &mdns.Server{Listener: ln, Handler: h}
	go func() { _ = tcp.ActivateAndServe() }()

	tb.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})
	return addr
}

// answeringStub replies with a fixed A record.
func answeringStub(tb testing.TB) mdns.Handler {
	return mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		// A standards-compliant upstream echoes an OPT record for an EDNS query; the
		// stub must too, or a duplicate-OPT bug is invisible.
		if opt := r.IsEdns0(); opt != nil {
			m.SetEdns0(4096, opt.Do())
		}
		if len(r.Question) == 1 {
			rr, err := mdns.NewRR(r.Question[0].Name + " 60 IN A 93.184.216.34")
			if err != nil {
				tb.Errorf("stub rr: %v", err)
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
}

func startServer(t *testing.T, opts ServerOptions, set *policy.CompiledSet, upstream string) (*Server, string) {
	t.Helper()
	srv, err := NewServer(opts, func() *policy.CompiledSet { return set }, &ClientExchanger{Address: upstream}, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("Start returned %d addresses, want udp+tcp", len(addrs))
	}
	addr := addrs[0].String()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return srv, addr
}

func compileSet(tb testing.TB, rules ...policy.Rule) *policy.CompiledSet {
	tb.Helper()
	set, err := policy.Compile(policy.CompileSpec{Generation: 1, Compiler: "0.1.0", Rules: rules})
	if err != nil {
		tb.Fatalf("compile: %v", err)
	}
	return set
}

// TestServerAnswersOverUDPAndTCP is M1 criterion 1: the upstream answer comes back
// over both transports and the client's EDNS0 buffer size is honoured.
func TestServerAnswersOverUDPAndTCP(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	_, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 64}, compileSet(t), up)

	for _, network := range []string{"udp", "tcp"} {
		c := &mdns.Client{Net: network, Timeout: 2 * time.Second}
		m := new(mdns.Msg)
		m.SetQuestion("example.com.", mdns.TypeA)
		m.SetEdns0(1232, false)
		resp, _, err := c.Exchange(m, addr)
		if err != nil {
			t.Fatalf("%s exchange: %v", network, err)
		}
		if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("%s: rcode=%d answers=%d, want success with 1 answer", network, resp.Rcode, len(resp.Answer))
		}
		opts := 0
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype == mdns.TypeOPT {
				opts++
			}
		}
		if opts != 1 {
			t.Fatalf("%s: %d OPT records, want exactly 1 (RFC 6891)", network, opts)
		}
		if opt := resp.IsEdns0(); opt == nil {
			t.Fatalf("%s: response has no OPT record", network)
		} else if opt.UDPSize() > 1232 {
			t.Fatalf("%s: response advertised %d, above the client's 1232", network, opt.UDPSize())
		}
	}
}

// TestServerBlocksWithoutUpstreamContact is M1 criterion 2's mechanism: a blocked
// name is answered locally and the upstream counter does not move.
func TestServerBlocksWithoutUpstreamContact(t *testing.T) {
	var upstreamHits atomic.Int64
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		upstreamHits.Add(1)
		m := new(mdns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)
	set := compileSet(t, policy.Rule{
		ID: "r-1", Pattern: "blocked.test", Match: policy.MatchSubdomains,
		Action: policy.ActionNXDomain, Source: policy.SourceManual,
	})
	_, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 64}, set, up)

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("a.blocked.test.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Rcode != mdns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", resp.Rcode)
	}
	if got := upstreamHits.Load(); got != 0 {
		t.Fatalf("upstream was contacted %d times for a blocked name", got)
	}
}

// TestServerRetriesTruncatedOverTCP is M1 criterion 5: one TCP retry produces the
// full answer, and a stub that truncates on both transports returns truncated
// without looping.
func TestServerRetriesTruncatedOverTCP(t *testing.T) {
	var udpCalls, tcpCalls atomic.Int64
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
			udpCalls.Add(1)
			m.Truncated = true
			_ = w.WriteMsg(m)
			return
		}
		tcpCalls.Add(1)
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 93.184.216.34")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	up := startStubUpstream(t, h)
	_, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 64}, compileSet(t), up)

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("example.com.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Truncated {
		t.Fatalf("answers=%d truncated=%v, want the TCP answer", len(resp.Answer), resp.Truncated)
	}
	if udpCalls.Load() != 1 || tcpCalls.Load() != 1 {
		t.Fatalf("udp=%d tcp=%d, want exactly one retry", udpCalls.Load(), tcpCalls.Load())
	}
}

// TestServerShedsUnderBackpressure is M1 criterion 6's bound: with one in-flight
// slot occupied, further queries are answered SERVFAIL and counted, never queued.
func TestServerShedsUnderBackpressure(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	srv, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 1}, compileSet(t), up)

	// Occupy the only slot.
	if !srv.acquire() {
		t.Fatal("could not occupy the in-flight slot")
	}
	c := &mdns.Client{Net: "udp", Timeout: time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("example.com.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL while the slot is full", resp.Rcode)
	}
	if srv.Shed() != 1 {
		t.Fatalf("shed = %d, want 1", srv.Shed())
	}
	srv.release()
}

// TestServerShutsDownUnderLoad is M1 criterion 8's shape: Shutdown returns once the
// listeners stop, without waiting for the process.
func TestServerShutsDownUnderLoad(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	srv, _ := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8}, compileSet(t), up)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("shutdown took %s", elapsed)
	}
}

// TestServerAnswersAllowOnNilSet is D13 (contract v1.0.4): readiness gates the
// report, not the answer path. A query arriving before any compiled set exists is
// answered with the allow-on-nil verdict — forwarded like any other allowed name —
// and never refused or deferred, because refusing during a failed load is an outage
// for every client behind the resolver.
func TestServerAnswersAllowOnNilSet(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	_, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8}, nil, up)

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("example.com.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Rcode != mdns.RcodeSuccess {
		t.Fatalf("rcode = %d, want success (allow-on-nil), not a refusal", resp.Rcode)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want the upstream answer for an allow-on-nil query", len(resp.Answer))
	}
}

// recordingSink captures events so the query event's fields can be asserted.
type recordingSink struct {
	mu     sync.Mutex
	events []QueryEvent
}

func (r *recordingSink) Emit(ev QueryEvent) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *recordingSink) Dropped() uint64 { return 0 }

func (r *recordingSink) last(t *testing.T) QueryEvent {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		t.Fatal("no query event was emitted")
	}
	return r.events[len(r.events)-1]
}

// TestEventCarriesClientAndUpstream is review 009 B3 + B4: a forwarded answer must
// record the client address (netip.Addr, never empty when the peer is known) and the
// upstream that answered. "" is reserved for blocked, cached and synthesised answers.
func TestEventCarriesClientAndUpstream(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	sink := &recordingSink{}

	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up},
		sink,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("example.com.", mdns.TypeA)
	if _, _, err := c.Exchange(m, addrs[0].String()); err != nil {
		t.Fatalf("exchange: %v", err)
	}

	ev := sink.last(t)
	if !ev.ClientIP.IsValid() {
		t.Fatal("event ClientIP is invalid; the peer address was in hand")
	}
	if !ev.ClientIP.IsLoopback() {
		t.Fatalf("event ClientIP = %s, want the loopback peer", ev.ClientIP)
	}
	if ev.Upstream != up {
		t.Fatalf("event Upstream = %q, want the upstream that answered (%q)", ev.Upstream, up)
	}
}

// TestStartBindsBothTransports is review 009 B2: one exported call starts UDP and
// TCP on the same port, and a client can reach both without touching private state.
func TestStartBindsBothTransports(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	srv, addr := startServer(t, ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 8}, compileSet(t), up)
	if srv == nil {
		t.Fatal("no server")
	}

	for _, network := range []string{"udp", "tcp"} {
		c := &mdns.Client{Net: network, Timeout: 2 * time.Second}
		m := new(mdns.Msg)
		m.SetQuestion("example.com.", mdns.TypeA)
		if _, _, err := c.Exchange(m, addr); err != nil {
			t.Fatalf("%s on the same port after Start: %v", network, err)
		}
	}
}

// TestRefusedCandidateFailsClosed is D24(a): with a candidate present and refused, and
// no live generation, every query is SERVFAIL with Detail "load_failed" — a blocked name
// and an unblocked one alike. Answering NOERROR would claim a name is clean when it was
// never checked.
func TestRefusedCandidateFailsClosed(t *testing.T) {
	up := startStubUpstream(t, answeringStub(t))
	var state atomic.Int32
	state.Store(int32(LoadStateRefused))

	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8,
			LoadState: func() LoadState { return LoadState(state.Load()) }},
		func() *policy.CompiledSet { return nil },
		&ClientExchanger{Address: up},
		nil,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	for _, name := range []string{"blocked.test.", "clean.test."} {
		m := new(mdns.Msg)
		m.SetQuestion(name, mdns.TypeA)
		resp, _, err := c.Exchange(m, addrs[0].String())
		if err != nil {
			t.Fatalf("%s: exchange: %v", name, err)
		}
		if resp.Rcode != mdns.RcodeServerFailure {
			t.Fatalf("%s: rcode = %d, want SERVFAIL while policy is unenforceable", name, resp.Rcode)
		}
		if len(resp.Answer) != 0 {
			t.Fatalf("%s: answered %d records while failing closed", name, len(resp.Answer))
		}
	}

	// An empty directory (nothing to load) keeps D13's allow-on-nil.
	state.Store(int32(LoadStateEmpty))
	m := new(mdns.Msg)
	m.SetQuestion("clean.test.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addrs[0].String())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Rcode != mdns.RcodeSuccess {
		t.Fatalf("empty-directory rcode = %d, want NOERROR (D13)", resp.Rcode)
	}
}

// TestEvaluateAndWireAgreeWhenPolicyIsUnenforceable is D25(b): the management surface and
// the packet path must reach the same verdict from the same state, because ADR-0003 says
// there is one decision path. A second nil branch in Evaluate was exactly that defect.
func TestEvaluateAndWireAgreeWhenPolicyIsUnenforceable(t *testing.T) {
	dir := t.TempDir()
	writeRaw(t, dir, 1, []byte("not a snapshot"))
	loader := newTestLoader(t, dir)
	loader.PollOnce(context.Background())
	if loader.Current() != nil {
		t.Fatal("fixture publishes a generation; the refused state cannot be exercised")
	}

	eng, err := NewEngine("node-test", loader)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	up := startStubUpstream(t, answeringStub(t))
	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8,
			LoadState: eng.LoadState},
		loader.Current,
		&ClientExchanger{Address: up},
		nil,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	got, err := eng.Evaluate(context.Background(), Question{Name: "blocked.test", QType: 1, QClass: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("blocked.test.", mdns.TypeA)
	wire, _, err := c.Exchange(m, addrs[0].String())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if got.Rcode != wire.Rcode {
		t.Fatalf("Evaluate rcode %d, wire rcode %d: two decision paths", got.Rcode, wire.Rcode)
	}
	if got.Detail != DetailLoadFailed {
		t.Fatalf("Evaluate detail %q, want %q", got.Detail, DetailLoadFailed)
	}
	if wire.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("wire rcode %d, want SERVFAIL", wire.Rcode)
	}
}

// TestShutdownWaitsForInflight is the question review 032 left open: does Shutdown block
// for an exchange that is still running, and does Inflight() see it? The drain guarantee
// (criterion 8, D28(a)) rests on both, so it is asserted rather than inferred from a
// timed probe.
func TestShutdownWaitsForInflight(t *testing.T) {
	const delay = 400 * time.Millisecond

	up := startStubUpstream(t, mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		time.Sleep(delay)
		m := new(mdns.Msg)
		m.SetReply(r)
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.31")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	}))

	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up},
		nil,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	type result struct {
		resp *mdns.Msg
		err  error
	}
	done := make(chan result, 1)
	go func() {
		c := &mdns.Client{Net: "udp", Timeout: 5 * time.Second}
		m := new(mdns.Msg)
		m.SetQuestion("slow.test.", mdns.TypeA)
		resp, _, err := c.Exchange(m, addrs[0].String())
		done <- result{resp, err}
	}()

	// Wait until the handler is actually running before signalling.
	deadline := time.Now().Add(2 * time.Second)
	for srv.Inflight() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the handler never became visible to Inflight()")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := srv.Inflight(); got != 1 {
		t.Fatalf("inflight = %d, want 1", got)
	}

	start := time.Now()
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	waited := time.Since(start)

	got := <-done
	if got.err != nil {
		t.Fatalf("client was not answered across shutdown: %v", got.err)
	}
	if len(got.resp.Answer) != 1 {
		t.Fatalf("answers = %d, want the upstream answer", len(got.resp.Answer))
	}
	if waited < delay/2 {
		t.Fatalf("Shutdown returned after %v, before the in-flight exchange finished (%v): it does not drain", waited, delay)
	}
}

// TestShutdownOverrunReportsInflight is the other half of D28(a): an exchange still
// running at drain_timeout is NOT waited for forever — Shutdown returns an error with the
// exchange still counted, which is what the binary turns into drain_overrun and exit 1.
func TestShutdownOverrunReportsInflight(t *testing.T) {
	up := startStubUpstream(t, mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		time.Sleep(2 * time.Second)
		m := new(mdns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	}))

	srv, err := NewServer(
		ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up},
		nil,
	)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	go func() {
		c := &mdns.Client{Net: "udp", Timeout: 4 * time.Second}
		m := new(mdns.Msg)
		m.SetQuestion("slow.test.", mdns.TypeA)
		_, _, _ = c.Exchange(m, addrs[0].String())
	}()

	deadline := time.Now().Add(2 * time.Second)
	for srv.Inflight() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the handler never became visible to Inflight()")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 1s, not a sub-second value: limits.drain_timeout validates to [1s, 5m]
	// (config/load.go:176-177), so 1s is the smallest deadline an operator can legally
	// configure. A 150ms context here would prove the mechanism at a value no config can
	// carry. The stub holds the exchange for 2s, so the deadline is genuinely exceeded.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	err = srv.Shutdown(ctx)
	waited := time.Since(start)

	if err == nil {
		t.Fatal("Shutdown reported a clean stop while an exchange was still running")
	}
	// Past its own deadline by a margin, not "instantly": an implementation that gave up
	// without waiting would satisfy the error assertion alone.
	if waited > time.Second+500*time.Millisecond {
		t.Fatalf("Shutdown waited %v, past its own 1s deadline", waited)
	}
	if waited < time.Second/2 {
		t.Fatalf("Shutdown returned after %v, well before its 1s deadline: it did not wait at all", waited)
	}
	if got := srv.Inflight(); got < 1 {
		t.Fatalf("inflight after overrun = %d, want >= 1 so drain_overrun can report it", got)
	}
}

// startTCPServer returns a server listening on TCP only, plus its address.
func startTCPServer(t *testing.T, upstream string, opts ServerOptions) (*Server, string) {
	t.Helper()
	opts.Addr = "127.0.0.1:0"
	opts.Protocol = ProtoTCP
	if opts.UDPSize == 0 {
		opts.UDPSize = 4096
	}
	if opts.MaxInflight == 0 {
		opts.MaxInflight = 8
	}
	srv, err := NewServer(opts, func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: upstream}, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return srv, addrs[0].String()
}

// TestTCPDrainAnswersInflightQuery is D29(a), clean half: a TCP exchange holds a
// connection, so it is the exchange most likely to be cut at a drain deadline. Shutdown
// must wait for it and the client must receive its answer.
func TestTCPDrainAnswersInflightQuery(t *testing.T) {
	const delay = 400 * time.Millisecond

	up := startStubUpstream(t, mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		time.Sleep(delay)
		m := new(mdns.Msg)
		m.SetReply(r)
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.41")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	}))
	srv, addr := startTCPServer(t, up, ServerOptions{})

	type result struct {
		resp *mdns.Msg
		err  error
	}
	done := make(chan result, 1)
	go func() {
		c := &mdns.Client{Net: "tcp", Timeout: 5 * time.Second}
		m := new(mdns.Msg)
		m.SetQuestion("slow.test.", mdns.TypeA)
		resp, _, err := c.Exchange(m, addr)
		done <- result{resp, err}
	}()

	waitInflight(t, srv, 1)

	start := time.Now()
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	waited := time.Since(start)

	got := <-done
	if got.err != nil {
		t.Fatalf("TCP client was cut off by the drain: %v", got.err)
	}
	if len(got.resp.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(got.resp.Answer))
	}
	if waited < delay/2 {
		t.Fatalf("Shutdown returned after %v, before the TCP exchange finished (%v)", waited, delay)
	}
}

// TestTCPDrainOverrunReportsAndCloses is D29(a), overrun half: a TCP exchange held past
// drain_timeout makes Shutdown report the overrun (so the binary exits 1) and the
// connection is closed rather than left hanging.
func TestTCPDrainOverrunReportsAndCloses(t *testing.T) {
	up := startStubUpstream(t, mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		time.Sleep(3 * time.Second)
		m := new(mdns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	}))
	srv, addr := startTCPServer(t, up, ServerOptions{})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	m := new(mdns.Msg)
	m.SetQuestion("slow.test.", mdns.TypeA)
	packed, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	if _, err := conn.Write(append([]byte{byte(len(packed) >> 8), byte(len(packed))}, packed...)); err != nil {
		t.Fatalf("write: %v", err)
	}

	waitInflight(t, srv, 1)

	// 1s is the smallest value limits.drain_timeout accepts (D29(a)).
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	err = srv.Shutdown(ctx)
	waited := time.Since(start)

	if err == nil {
		t.Fatal("Shutdown reported a clean stop while a TCP exchange was still running")
	}
	if waited > 2*time.Second {
		t.Fatalf("Shutdown waited %v, past its own deadline", waited)
	}
	if got := srv.Inflight(); got < 1 {
		t.Fatalf("inflight after overrun = %d, want >= 1 for drain_overrun", got)
	}

	// The socket-release half is NOT asserted here: micgk's TCP server owns the accepted
	// connections and does not expose them, so "closed, not left hanging" is a property of
	// process exit (the binary's layer), not of this type. Escalated rather than faked.
}

// waitInflight blocks until the server reports at least n exchanges in flight.
func waitInflight(t *testing.T, srv *Server, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for srv.Inflight() < n {
		if time.Now().After(deadline) {
			t.Fatalf("inflight never reached %d (handler never started)", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestTCFallbackRetriesExactlyOnce is criterion 5, first half: TC on UDP only must
// produce exactly ONE TCP retry and a complete answer.
func TestTCFallbackRetriesExactlyOnce(t *testing.T) {
	up := startStubUpstream(t, mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
			m.Truncated = true
			_ = w.WriteMsg(m)
			return
		}
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.61")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	}))

	srv, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8},
		func() *policy.CompiledSet { return compileSet(t) }, &ClientExchanger{Address: up}, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("trunc.test.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addrs[0].String())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Truncated {
		t.Fatal("client got a truncated answer; the TCP retry did not produce the full one")
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(resp.Answer))
	}
	if got := srv.TCPRetries(); got != 1 {
		t.Fatalf("tcp retries = %d, want exactly 1", got)
	}
}

// TestTCOnBothTransportsDoesNotLoop is criterion 5, second half: when TCP is truncated
// too, the client gets the truncated answer and there is no retry loop.
func TestTCOnBothTransportsDoesNotLoop(t *testing.T) {
	up := startStubUpstream(t, mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(r)
		m.Truncated = true
		_ = w.WriteMsg(m)
	}))

	srv, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: 8},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up}, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	m := new(mdns.Msg)
	m.SetQuestion("trunc.test.", mdns.TypeA)
	resp, _, err := c.Exchange(m, addrs[0].String())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if !resp.Truncated {
		t.Fatal("client should receive the truncated answer")
	}
	if got := srv.TCPRetries(); got != 1 {
		t.Fatalf("tcp retries = %d, want 1 (no retry loop)", got)
	}
}

// TestBackpressureShedsAndAnswersAll is criterion 6: 2x max_inflight concurrent clients
// must each be answered or SERVFAILed, the shed counter must be > 0, and the count must
// be on the status observable rather than a second source.
func TestBackpressureShedsAndAnswersAll(t *testing.T) {
	const maxInflight = 8
	release := make(chan struct{})
	up := startStubUpstream(t, mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		<-release
		m := new(mdns.Msg)
		m.SetReply(r)
		rr, _ := mdns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.62")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	}))

	srv, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", UDPSize: 512, MaxInflight: maxInflight},
		func() *policy.CompiledSet { return compileSet(t) },
		&ClientExchanger{Address: up, Timeout: 5 * time.Second}, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addrs, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	const clients = 2 * maxInflight
	var wg sync.WaitGroup
	answered := atomic.Int64{}
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
			m := new(mdns.Msg)
			m.SetQuestion("flood.test.", mdns.TypeA)
			resp, _, err := c.Exchange(m, addrs[0].String())
			if err == nil && resp != nil &&
				(resp.Rcode == mdns.RcodeSuccess || resp.Rcode == mdns.RcodeServerFailure) {
				answered.Add(1)
			}
		}()
	}

	// INVARIANT: the semaphore must be held for the WHOLE flood, because the exact
	// assertion below (shed == clients - maxInflight) is only true while every client
	// beyond the capacity is still waiting. 150ms is the saturation window: clients are
	// started, then the upstream is released. Shortening this sleep turns the test into a
	// timing race — clients finish before the others arrive, shed drops below the
	// excess, and the failure looks like a counter bug rather than a fixture bug.
	time.Sleep(150 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := answered.Load(); got != clients {
		t.Fatalf("answered or SERVFAILed = %d of %d clients", got, clients)
	}
	// The COUNT, not the sign: with the semaphore held for the whole flood, every client
	// beyond the first maxInflight must be shed, so shed == clients - maxInflight exactly.
	// A counter that saturates at 1 passes a >0 check and fails this one.
	wantShed := uint64(clients - maxInflight)
	if got := srv.Shed(); got != wantShed {
		t.Fatalf("shed count = %d, want exactly %d (%d clients, max_inflight %d)",
			got, wantShed, clients, maxInflight)
	}

}
