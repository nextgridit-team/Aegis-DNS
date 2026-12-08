package acceptance

// Milestone criterion 8, the half the in-process drain tests cannot reach: the exit
// status. internal/dns proves that Shutdown waits for an in-flight exchange and that an
// overrun returns an error; it cannot prove that the BINARY turns a clean drain into exit
// 0 and an overrun into a non-zero status, because the signal handler, the drain timeout
// from the config file, errDrainOverrun and os.Exit all live in cmd/aegis-dns and no test
// ever sent a process a signal.
//
// Both tests here build the real daemon, start it on ephemeral ports against a stub
// upstream, put one exchange genuinely in flight at the upstream, and then send SIGTERM:
//
//	TestDrainOnSigtermExitsZero      - the client gets the upstream's answer AND the
//	                                   process exits 0 (udp and tcp, D29(a)).
//	TestDrainOverrunOnSigtermExitsNonZero - the exchange outlives the smallest LEGAL
//	                                   drain_timeout, and the process exits non-zero with
//	                                   drain_overrun in its output (D28(a)).
//
// SIGTERM is the signal the unit's ExecStop sends (main.go registers SIGINT and SIGTERM
// through one NotifyContext), so no extra flag or second signal is needed to reach the
// exit-code path.
//
// D29(b) budget: these two tests spawn a process each, build the binary once, and add
// about three seconds of wall clock in total — under the ten-second allowance — so they
// stay in the default suite rather than behind `make proof`.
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

// drainBinary builds cmd/aegis-dns once per test binary. Rebuilding it for each test
// would add a compile to the wall clock the D29(b) budget measures, and the binary does
// not change between them.
var drainBinary = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "aegis-dns-drain-*")
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, "aegis-dns")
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
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stub udp: %v", err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		_ = pc.Close()
		t.Fatalf("listen stub tcp on %s: %v", pc.LocalAddr(), err)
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
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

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
	d := &daemon{cmd: cmd, log: logPath, addr: addr}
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
	return d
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
// The timeout is 1s — the smallest LEGAL drain_timeout (config/load.go validates
// [1s, 5m]) — and the upstream stalls 2.5s, so the overrun is by 1.5s. A sub-second
// timeout here would prove a configuration no operator can run.
func TestDrainOverrunOnSigtermExitsNonZero(t *testing.T) {
	const stall = 2500 * time.Millisecond

	up := startDelayedUpstream(t, stall)
	d := startDaemon(t, "udp", up.addr, time.Second, 5*time.Second)

	name := "overrun.synthetic.test."
	pending := queryAsync(d.addr, name, "udp")
	awaitArrival(t, up, pending)

	start := time.Now()
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	err := d.cmd.Wait()
	waited := time.Since(start)
	out := d.output()

	if code := exitCode(err); code == 0 || code == -1 || code == -2 {
		// -1 (killed by a signal) is not a pass either: it would mean the process was
		// stopped by something other than its own drain_timeout path.
		t.Fatalf("a drain overrun exited %d, want a non-zero exit from errDrainOverrun\n---- daemon output ----\n%s", code, out)
	}
	if code := exitCode(err); code != 1 {
		t.Fatalf("drain overrun exit code = %d, want 1 (main prints the error and exits 1)\n---- output ----\n%s", code, out)
	}
	// The overrun must be REPORTED, not merely reflected in the status: an operator
	// reads the log, and "exited 1" alone does not say which exchange or which bound.
	for _, want := range []string{"drain_overrun", "inflight_at_deadline=1", "drain_timeout=1s"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the overrun was not reported: output has no %q\n---- output ----\n%s", want, out)
		}
	}
	if strings.Contains(out, "msg=stopped") {
		t.Fatalf("an overrun also reported a clean stop\n---- output ----\n%s", out)
	}
	if !strings.Contains(out, "drain overrun: in-flight exchanges did not finish") {
		t.Fatalf("the process exited without saying why\n---- output ----\n%s", out)
	}
	// The drain waited for its deadline and then returned; it did not hang on the
	// stalled exchange or return instantly.
	if waited < time.Second || waited > 4*time.Second {
		t.Fatalf("the overrun surfaced after %v, want ~1s (the drain_timeout)", waited)
	}

	// The client is the casualty D28(a) acknowledges: it gets no answer. Bounded at 1s
	// because a UDP client that receives nothing simply times out at its own 6s — waiting
	// that long to prove "nothing arrived" would add six seconds of wall clock to the
	// D29(b) budget for no extra evidence, and the process has already exited, so a reply
	// could only be one already sitting on loopback.
	select {
	case res := <-pending:
		if res.err == nil {
			t.Fatalf("the client was answered %v after the drain deadline; an overrun means it gets no answer", res.addrs)
		}
	case <-time.After(time.Second):
		// Still nothing: the answer never came, which is the overrun's stated cost.
	}
}
