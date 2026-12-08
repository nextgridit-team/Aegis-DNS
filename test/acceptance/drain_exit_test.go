package acceptance

// Milestone criterion 8, the half the in-process drain tests cannot reach: the exit
// status. internal/dns proves that Shutdown waits for an in-flight exchange and that an
// overrun returns an error; it cannot prove that the BINARY turns a clean drain into exit
// 0 and an overrun into a non-zero status, because the signal handler, the drain timeout
// from the config file, errDrainOverrun and os.Exit all live in cmd/aegis-dns and no test
// ever sent a process a signal.
//
// Three tests here build the real daemon, start it on ephemeral ports against a stub
// upstream, put one exchange genuinely in flight at the upstream, and then send SIGTERM:
//
//	TestDrainOnSigtermExitsZero      - the client gets the upstream's answer AND the
//	                                   process exits 0 (udp and tcp, D29(a)).
//	TestDrainOverrunOnSigtermExitsNonZero - the exchange outlives the smallest LEGAL
//	                                   drain_timeout, and the process exits 1 with
//	                                   drain_overrun in its output (udp and tcp, D28(a)).
//	TestDrainOverrunHonoursAConfiguredTwoSecondTimeout - the overrun surfaces at the
//	                                   CONFIGURED 2s, not at a 1s constant (D28(a)).
//
// SIGTERM is the signal the unit's ExecStop sends (main.go registers SIGINT and SIGTERM
// through one NotifyContext), so no extra flag or second signal is needed to reach the
// exit-code path.
//
// D29(b) budget: these tests spawn a process each, build the binary once, and run at about
// 8.2s with -race on the host (1.2s clean drain, 3.3s overrun udp+tcp, 2.7s two-second
// timeout). The quantity the rule measures is the INCREMENT, and that is ~3.4s: the
// test/acceptance package measured 6.35-6.82s before the TCP-overrun and 2s-timeout cases
// were added and 9.75-9.98s after, confirmed from two directions (whole package, and the
// drain-only delta 4.74-4.77s -> 8.13-8.19s; REVIEW-144 §6). The original pair was 3.88s,
// measured 3.79s in the pinned builder container (REVIEW-143).
//
// Say the uncomfortable half plainly: 3.4s of increment looks comfortable against a
// ten-second allowance, but the package's ABSOLUTE latency is now ~10s, which is where the
// D29(b) line is drawn. The budget is spent. These tests stay in the default suite rather
// than behind `make proof`, but a fourth spawned-process case here is a budget decision,
// not a quiet addition: the lever is a build tag or an AEGIS_DRAIN_SLOW-style env var on
// the two newest cases, which buys back the ~3.4s and leaves the pre-existing udp overrun
// in the default suite (REVIEW-144 §6).
//
// The "in flight" guarantee is a 400ms hold plus an arrival event, not a handshake: the
// signal lands ~6µs (measured) after the stub reports the query, so the window for the
// daemon to finish the exchange before SIGTERM is real in principle and empty in practice.
// Replacing the hold with a release channel that the test closes only after Process.Signal
// returns is reviewed as NIT-5 and DEFERRED here deliberately: it restructures how the
// proof works rather than tightening it, so it deserves its own review rather than riding
// in a hygiene commit. Do not read the margin as structural.
//
// Still not proven here, recorded rather than faked: that the overrun path RELEASES the
// socket while the process is still alive. Shutdown closes the listener at its deadline and
// returns, and main exits immediately after, so the interval in which "process alive, port
// refused" is observable is microseconds wide; an assertion made after the process has
// exited would pass because the kernel closed the socket, whatever Shutdown did. The honest
// place for that proof is internal/dns, where Shutdown returns before the process ends (see
// the note on TestTCPDrainOverrunReportsAndCloses). Open, by choice.
//
// The stub upstream is in-process (a miekg handler with a delay) rather than
// cmd/stub-upstream, for one reason that matters to a test about a signal: the test has
// to know the moment the daemon's exchange is actually at the upstream, so that SIGTERM
// cannot land before the query is in flight or after the answer has come back. The stub's
// handler signals a channel, which turns "in flight" from a sleep-and-hope into an event.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// stubAnswer is the address the stub upstream answers with. The drain test asserts THIS
// address, so "the client was answered" cannot be satisfied by the resolver inventing a
// reply.
const stubAnswer = "192.0.2.53"

// drainTempDir is the one directory drainBinary builds into. TestMain creates it and
// removes it after m.Run, so an invocation of the package leaves no binary behind: the
// directory holds a ~11MB executable (measured, REVIEW-143) and leaking one per run
// accumulates without bound on a developer's host. sync.OnceValues cannot take a *testing.T,
// so the removal cannot hang off t.Cleanup here; TestMain is the hook that owns the whole
// test binary.
var drainTempDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "aegis-dns-drain-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create the drain binary dir: %v\n", err)
		os.Exit(1)
	}
	drainTempDir = dir
	code := m.Run()
	if err := os.RemoveAll(dir); err != nil {
		// A failed removal is a leak, and a leak is a failure: say so rather than exit 0
		// over it. (Unlinking a still-running binary works on Linux, so this is not a
		// false alarm for a test that leaked a process.)
		fmt.Fprintf(os.Stderr, "remove the drain binary dir %s: %v\n", dir, err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// drainBinary builds cmd/aegis-dns once per test binary. Rebuilding it for each test
// would add a compile to the wall clock the D29(b) budget measures, and the binary does
// not change between them.
var drainBinary = sync.OnceValues(func() (string, error) {
	if drainTempDir == "" {
		return "", errors.New("drainBinary: TestMain did not create the binary dir")
	}
	out := filepath.Join(drainTempDir, "aegis-dns")
	cmd := exec.Command("go", "build", "-o", out, "./cmd/aegis-dns")
	cmd.Dir = mustRepoRoot()
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build aegis-dns: %w\n%s", err, b)
	}
	return out, nil
})

func mustRepoRoot() string {
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "."
	}
	return filepath.Dir(strings.TrimSpace(string(out)))
}

// delayedUpstream is a stub resolver on both transports that holds each exchange open for
// a fixed delay and reports each query as it arrives. It must serve both: the daemon
// forwards a query over the transport the CLIENT used, so a TCP client query reaches the
// upstream over TCP.
type delayedUpstream struct {
	addr    string
	arrived chan string
}

// startDelayedUpstream binds UDP and TCP on one ephemeral port. The sockets are bound by
// the test, so the address is known before the first query and no readiness probe (which
// would itself be delayed) is needed.
func startDelayedUpstream(t *testing.T, delay time.Duration) *delayedUpstream {
	t.Helper()
	// Two listens on one port number are not atomic: the UDP bind picks an ephemeral port and
	// another process on a shared host can take that number for TCP before the second bind.
	// Observed as a flake under -count=3 and on a loaded box ("listen tcp 127.0.0.1:PORT:
	// bind: address already in use"), before any exchange exists — a setup collision, not a
	// statement about the daemon. Retrying turns it into a scheduling event; five attempts on
	// a 32-bit ephemeral space is not a real risk of looping.
	var (
		pc  net.PacketConn
		ln  net.Listener
		err error
	)
	for attempt := 0; attempt < 5; attempt++ {
		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen stub udp: %v", err)
		}
		ln, err = net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			break
		}
		_ = pc.Close()
	}
	if err != nil {
		t.Fatalf("listen stub tcp on the udp port after 5 attempts: %v", err)
	}
	up := &delayedUpstream{addr: pc.LocalAddr().String(), arrived: make(chan string, 8)}
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		// Report arrival BEFORE the delay: that instant is when the daemon has an
		// exchange open and waiting on this stub.
		select {
		case up.arrived <- r.Question[0].Name:
		default:
		}
		time.Sleep(delay)
		m := new(mdns.Msg)
		m.SetReply(r)
		rr, err := mdns.NewRR(r.Question[0].Name + " 60 IN A " + stubAnswer)
		if err == nil {
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	udpSrv := &mdns.Server{PacketConn: pc, Handler: handler}
	tcpSrv := &mdns.Server{Listener: ln, Handler: handler}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = udpSrv.ActivateAndServe()
	}()
	go func() {
		defer wg.Done()
		_ = tcpSrv.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
		wg.Wait()
	})
	return up
}

// daemon is a running cmd/aegis-dns with its output going to a file rather than a
// bytes.Buffer: the test reads that file while the process is still writing to it, and a
// buffer shared with a goroutine would be a data race under the gate's -race.
type daemon struct {
	cmd  *exec.Cmd
	log  string
	addr string
}

// startDaemon writes one config with a single listener over the given transport, starts
// the daemon, and waits for its "serving" line — the moment its listeners are bound.
//
// The listener address is 127.0.0.1:0 and the bound port is read back from the daemon's own
// msg=serving listeners=[...] line. The alternative — probe a free port with net.Listen,
// close it, and hand the number to the daemon — is a TOCTOU: another process can take the
// port in the gap, and in a test whose whole subject is a socket that is the one flake
// vector worth designing out (REVIEW-143, NIT-2). Reading the address the daemon says it is
// serving on is also what an operator does, so the test trusts the same evidence a reader
// of the log would. It is practical because internal/dns supports a :0 listener and
// already retries the UDP/TCP pairing when it does (server.go Start), so the retry lives in
// production rather than in the test. A daemon that never prints a listener address fails
// here loudly; nothing is defaulted.
func startDaemon(t *testing.T, transport, upstream string, drainTimeout, upstreamTimeout time.Duration) *daemon {
	t.Helper()
	bin, err := drainBinary()
	if err != nil {
		t.Fatalf("%v", err)
	}

	dir := t.TempDir()
	snapDir := filepath.Join(dir, "snap")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}
	addr := "127.0.0.1:0"

	cfg := map[string]any{
		"snapshot": map[string]any{"dir": snapDir, "poll_interval": "100ms"},
		"limits":   map[string]any{"drain_timeout": drainTimeout.String()},
		"listeners": []map[string]any{{
			"name": transport, "address": addr, "protocol": transport,
			"udp_size": 1232, "read_timeout": "5s", "write_timeout": "5s", "max_tcp_queries": 64,
		}},
		"upstreams": []map[string]any{{
			"name": "stub", "address": upstream, "transport": "udp",
			"pool_size": 2, "timeout": upstreamTimeout.String(), "weight": 1, "enabled": true,
		}},
		"routes": []map[string]any{{"id": "default", "upstreams": []string{"stub"}}},
		"log":    map[string]any{"level": "info", "format": "text"},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgPath := filepath.Join(dir, "aegis-dns.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	logPath := filepath.Join(dir, "daemon.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	cmd := exec.Command(bin, "-config", cfgPath)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start aegis-dns: %v", err)
	}
	d := &daemon{cmd: cmd, log: logPath}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = logFile.Close()
		if t.Failed() {
			t.Logf("---- aegis-dns output ----\n%s", d.output())
		}
	})

	waitFor(t, "the daemon to report serving on "+transport, 15*time.Second, func() bool {
		return strings.Contains(d.output(), "msg=serving")
	})
	served, err := servedAddr(d.output())
	if err != nil {
		t.Fatalf("the daemon never reported a usable listener address: %v\n---- daemon output ----\n%s", err, d.output())
	}
	d.addr = served
	return d
}

// servedAddr extracts the bound address from the daemon's own msg=serving line. The one
// listener in this test's config makes the list a single entry; anything else is a failure
// rather than a guess, because guessing the address is what this test no longer does.
func servedAddr(output string) (string, error) {
	const marker = "msg=serving"
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, marker) {
			continue
		}
		_, rest, ok := strings.Cut(line, "listeners=[")
		if !ok {
			return "", fmt.Errorf("the serving line carries no listeners=[...] field: %s", strings.TrimSpace(line))
		}
		list, _, ok := strings.Cut(rest, "]")
		if !ok {
			return "", fmt.Errorf("the serving line's listeners field is unterminated: %s", strings.TrimSpace(line))
		}
		addrs := strings.Fields(list)
		if len(addrs) != 1 {
			return "", fmt.Errorf("the serving line lists %d listeners, want the one this config declares: %v", len(addrs), addrs)
		}
		_, port, err := net.SplitHostPort(addrs[0])
		if err != nil {
			return "", fmt.Errorf("the serving line's listener is not host:port: %q: %w", addrs[0], err)
		}
		if port == "" || port == "0" {
			return "", fmt.Errorf("the serving line's listener has no bound port: %q", addrs[0])
		}
		return addrs[0], nil
	}
	return "", errors.New("no msg=serving line with a listeners=[...] field in the daemon output")
}

// output reads the daemon's log file as it stands. Safe while the process is running
// because it is a file read, not a shared buffer.
func (d *daemon) output() string {
	b, err := os.ReadFile(d.log)
	if err != nil {
		return ""
	}
	return string(b)
}

// exitCode is the process's exit status; -1 means it was signalled rather than exiting.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -2
}

// exchange issues one query and returns the answer's A records.
type exchange struct {
	addrs []string
	err   error
}

func queryAsync(addr, name, network string) <-chan exchange {
	done := make(chan exchange, 1)
	go func() {
		m := new(mdns.Msg)
		m.SetQuestion(name, mdns.TypeA)
		c := &mdns.Client{Net: network, Timeout: 6 * time.Second}
		resp, _, err := c.Exchange(m, addr)
		if err != nil {
			done <- exchange{err: err}
			return
		}
		var addrs []string
		for _, rr := range resp.Answer {
			if a, ok := rr.(*mdns.A); ok {
				addrs = append(addrs, a.A.String())
			}
		}
		done <- exchange{addrs: addrs}
	}()
	return done
}

// awaitArrival blocks until the stub upstream has seen a query, which is the moment the
// daemon holds it in flight. A client that gives up first is a failure of the setup, not
// of the property, so its error is reported rather than waited out.
func awaitArrival(t *testing.T, up *delayedUpstream, pending <-chan exchange) string {
	t.Helper()
	select {
	case name := <-up.arrived:
		return name
	case res := <-pending:
		t.Fatalf("the client gave up before its query reached the stub upstream: err=%v answers=%v", res.err, res.addrs)
		return ""
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon's query never reached the stub upstream, so nothing was in flight to drain")
		return ""
	}
}

// TestDrainOnSigtermExitsZero is D29(a) at the level the criterion is written: a real
// SIGTERM arrives while a real query is being answered, the client receives the answer,
// and the process exits 0.
//
// Both assertions are required and both bite. The exit status alone would be satisfied by
// a daemon that drops the query and exits cleanly; the answer alone would be satisfied by
// drain code the binary never reaches on a signal.
func TestDrainOnSigtermExitsZero(t *testing.T) {
	const delay = 400 * time.Millisecond

	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			up := startDelayedUpstream(t, delay)
			// 1s is the smallest value limits.drain_timeout accepts; the exchange
			// finishes in ~400ms, well inside it, so this is a clean drain.
			d := startDaemon(t, transport, up.addr, time.Second, 3*time.Second)

			// A name no earlier query has touched, so the answer cannot come from the
			// cache: the upstream has to be reachable across the signal for the client
			// to be answered.
			name := "drain." + transport + ".synthetic.test."
			pending := queryAsync(d.addr, name, transport)
			got := awaitArrival(t, up, pending)
			if got != name {
				t.Fatalf("the upstream was asked %q, want the test's in-flight query %q", got, name)
			}

			if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("SIGTERM: %v", err)
			}

			res := <-pending
			if res.err != nil {
				t.Fatalf("%s client was not answered across SIGTERM: %v\n---- daemon output ----\n%s",
					transport, res.err, d.output())
			}
			if len(res.addrs) != 1 || res.addrs[0] != stubAnswer {
				t.Fatalf("%s answers after SIGTERM = %v, want [%s] from the stub upstream",
					transport, res.addrs, stubAnswer)
			}

			if err := d.cmd.Wait(); err != nil {
				t.Fatalf("a drained exchange exited %d (%v), want 0\n---- daemon output ----\n%s",
					exitCode(err), err, d.output())
			}
			out := d.output()
			if !strings.Contains(out, "msg=stopped") {
				t.Fatalf("the daemon exited 0 without reporting a clean stop\n---- output ----\n%s", out)
			}
			if strings.Contains(out, "drain_overrun") {
				t.Fatalf("a clean drain reported drain_overrun\n---- output ----\n%s", out)
			}
		})
	}
}

// TestDrainOverrunOnSigtermExitsNonZero is D28(a) reachable from the outside: an exchange
// that outlives limits.drain_timeout is not waited for forever, the process says so, and
// it does not claim a clean stop with exit 0.
//
// Both transports run it. The exit path is shared in supervise, so UDP-only was not wrong,
// but the asymmetry with the clean-drain test (which proves udp and tcp) would leave a
// reader asking whether TCP's overrun reaches the exit code at all. It does; here is the
// evidence rather than the argument.
//
// The timeout is 1s — the smallest LEGAL drain_timeout (config/load.go validates
// [1s, 5m]) — and the upstream holds the exchange for 1.6s, so it is still in flight 600ms
// after the deadline: the overrun is real, not a rounding error. The hold is not longer
// because the stub's Shutdown waits for its own sleeping handler, so every extra millisecond
// of hold is a millisecond of wall clock after the outcome is already decided (D29(b)).
// A sub-second timeout here would prove a configuration no operator can run. The second
// test, TestDrainOverrunHonoursAConfiguredTwoSecondTimeout, runs the same shape at 2s so the
// "1s" cannot be a constant in the binary.
//
// The wait is bracketed by [1s, 1.7s] and both ends are chosen against measurements, not
// rounded:
//
//   - Upper bound 1.7s. The bracket has to exclude the next plausible constant, 2s, or the
//     pair proves less than it claims: a config-blind binary that drains at 2s would pass a
//     timing bracket of [1s, 4s] whenever the exchange stayed in flight past 2s. With 1.7s
//     the timing check alone rejects a ~2s wait, so the discrimination no longer rides on a
//     second assertion (the exit code) or on the hold staying below 2s. Justified against
//     both numbers it has to separate: the clean 1s wait measured 1.005-1.019s at loadavg
//     220 (REVIEW-144 §5) and 1.0008-1.0018s at loadavg 8-9 on this host, so 1.7s is ~680ms
//     of headroom above the measurement and 300ms of clearance below the 2s constant it must
//     exclude. It is the upper end of the only interval that does both; 4s did not, and 2s
//     would exclude the constant by exactly zero.
//   - Lower bound 1s, the configured deadline itself. This is the tightest number in the
//     suite — 0.8ms of measured slack here, 4.5ms at loadavg 220 — but it is structurally
//     non-negative: `waited` is measured from before Process.Signal, while the deadline clock
//     starts inside the process only after it has handled the signal, so the earliest
//     observable return is the full deadline plus the Wait for the kernel to report the exit.
//     waited >= wantDrain by construction, so the 4.5ms is not a margin that a loaded box can
//     consume. Lowering it would stop catching an instant return; raising it would tolerate a
//     short constant for nothing. It stays at the deadline, with the reason written down
//     instead of a number that reads like zero margin.
func TestDrainOverrunOnSigtermExitsNonZero(t *testing.T) {
	const stall = 1600 * time.Millisecond

	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			up := startDelayedUpstream(t, stall)
			d := startDaemon(t, transport, up.addr, time.Second, 5*time.Second)

			name := "overrun." + transport + ".synthetic.test."
			pending := queryAsync(d.addr, name, transport)
			if got := awaitArrival(t, up, pending); got != name {
				t.Fatalf("the upstream was asked %q, want the test's in-flight query %q", got, name)
			}
			assertOverrun(t, transport, d, pending, time.Second, time.Second, 1700*time.Millisecond)
		})
	}
}

// TestDrainOverrunHonoursAConfiguredTwoSecondTimeout proves the drain uses the CONFIGURED
// drain_timeout rather than a constant that happens to be 1s: with
// 2s configured against a 2.6s hold, an overrun must surface at ~2s — still 600ms of
// exchange open past the deadline. A hardcoded 1s fails the lower bound; a hardcoded 2s or
// more fails the 1s case above (its bracket ends at 1.7s, and a constant that outlasts the
// 1.6s hold turns the overrun into a clean drain that exits 0). Without this pair, "it
// drains at 1s" would be proved by a binary that always drains at 1s, and the config would
// be decoration.
//
// UDP only, deliberately, and that is a budget decision rather than an oversight
// (REVIEW-144 NIT-4 / §8.3): what this case adds over the pair above is config-vs-constant,
// a property of supervise, which both transports share — and the 1s case already proves
// that both transports reach the overrun exit path. A tcp subtest here would re-prove the
// transport half while adding ~1.6s (measured: the 1s case's tcp subtest) and pushing
// test/acceptance past the ~10s the D29(b) line draws, which it already sits on. Buy the
// matrix back with a budget decision, not by spending the last second quietly.
func TestDrainOverrunHonoursAConfiguredTwoSecondTimeout(t *testing.T) {
	up := startDelayedUpstream(t, 2600*time.Millisecond)
	d := startDaemon(t, "udp", up.addr, 2*time.Second, 6*time.Second)

	name := "overrun.two-second.synthetic.test."
	pending := queryAsync(d.addr, name, "udp")
	if got := awaitArrival(t, up, pending); got != name {
		t.Fatalf("the upstream was asked %q, want the test's in-flight query %q", got, name)
	}
	// Brackets around 2s wide enough for scheduler noise on a loaded box and far enough
	// from both 1s and 3s that neither a 1s nor a 3s constant can pass. The lower end is
	// also disjoint from the 1s case's 1.7s upper bound by design: no single wait can satisfy
	// both cases, so a constant cannot straddle them.
	assertOverrun(t, "udp", d, pending, 2*time.Second, 1800*time.Millisecond, 3*time.Second)
}

// assertOverrun sends SIGTERM to a daemon holding one exchange, waits for the process to
// exit, and asserts every externally observable property of an overrun: exit status 1, the
// drain_overrun report naming the configured deadline, the stderr reason, no clean stop, a
// wait bracketed by [lo, hi], and a client that got no answer.
func assertOverrun(t *testing.T, transport string, d *daemon, pending <-chan exchange, wantDrain, lo, hi time.Duration) {
	t.Helper()

	start := time.Now()
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	err := d.cmd.Wait()
	waited := time.Since(start)
	out := d.output()

	// One assertion, not two: `code != 1` already covers 0 and -1, and exitCode returns -2
	// only for an error that is not an *exec.ExitError (a test-setup failure), so a separate
	// branch for those values bought a different message and no extra proof. The message
	// keeps what mattered from it: -1 means killed by a signal, which is not a pass either.
	if code := exitCode(err); code != 1 {
		t.Fatalf("a %s drain overrun exited %d, want 1 (main prints the error and exits 1); -1 would mean it was killed rather than exiting through its drain_timeout path\n---- daemon output ----\n%s", transport, code, out)
	}
	// The overrun must be REPORTED, not merely reflected in the status: an operator reads
	// the log, and "exited 1" alone does not say which exchange or which bound.
	for _, want := range []string{"drain_overrun", "inflight_at_deadline=1", "drain_timeout=" + wantDrain.String()} {
		if !strings.Contains(out, want) {
			t.Fatalf("the %s overrun was not reported: output has no %q\n---- output ----\n%s", transport, want, out)
		}
	}
	if strings.Contains(out, "msg=stopped") {
		t.Fatalf("an overrun also reported a clean stop\n---- output ----\n%s", out)
	}
	// The reason is on stderr, prefixed by main — an operator's unit log shows both streams,
	// and "why did it exit 1" has to be answerable from them.
	if !strings.Contains(out, "aegis-dns: drain overrun: in-flight exchanges did not finish") {
		t.Fatalf("the %s process exited without saying why\n---- output ----\n%s", transport, out)
	}
	// The drain waited for its deadline and then returned; it did not hang on the stalled
	// exchange or return instantly.
	if waited < lo || waited > hi {
		t.Fatalf("the %s overrun surfaced after %v, want ~%v (the configured drain_timeout), bracketed by [%v, %v]",
			transport, waited, wantDrain, lo, hi)
	}

	// The client is the casualty D28(a) acknowledges: it gets no answer. The grace is half a
	// second, not the client's 6s timeout: the process has already exited and closed its
	// sockets, so the only answer that could still arrive is one already queued on loopback,
	// which the kernel delivers in microseconds. Waiting the full six would add three seconds
	// per transport to the D29(b) budget for no extra evidence.
	select {
	case res := <-pending:
		if res.err == nil {
			t.Fatalf("the %s client was answered %v after the drain deadline; an overrun means it gets no answer", transport, res.addrs)
		}
	case <-time.After(500 * time.Millisecond):
		// Still nothing: the answer never came, which is the overrun's stated cost.
	}
}
