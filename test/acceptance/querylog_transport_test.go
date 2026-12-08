// The query-log transport, proved with two real processes.
//
// The unit tests prove each end; this proves the seam. A resolver process answers queries and
// hands each one over an AF_UNIX datagram socket; a separate aegisd process binds that socket,
// receives, drains and writes query_log; then Stats — read over HTTP, the same way an operator
// reads it — counts the queries. Nobody here imports the product's internals: every step is a DNS
// query at one process or an HTTP call at the other.
//
// The second half is the failure path, and it is the one that matters for availability: with
// aegisd dead, the resolver must keep answering and must count the records it could not hand
// over. Both numbers are quoted into the run log, because a passing gate otherwise carries no
// evidence of what it measured.
package acceptance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// recordProof writes one measured line where a passing run can still be read later. t.Logf alone
// is discarded without -v, and the gate runs without it.
func recordProof(t *testing.T, format string, args ...any) {
	t.Helper()
	line := fmt.Sprintf(format, args...)
	t.Log(line)
	fmt.Fprintln(os.Stderr, line)
	path := os.Getenv("DNS_TEST_TAIL_LOG")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("cannot record the measurement in %q (DNS_TEST_TAIL_LOG): %v", path, err)
	}
	defer func() { _ = f.Close() }()
	if _, err := fmt.Fprintln(f, line); err != nil {
		t.Fatalf("cannot write the measurement to %q: %v", path, err)
	}
}

// TestQueryLogCrossesProcessesAndSurvivesADeadListener is the drill's transport leg:
//
//  1. one query answered by the resolver appears in query_log and is counted by Stats;
//  2. killed listener: the resolver still answers, and Dropped rises;
//  3. a restarted listener learns the count the resolver accumulated while it was gone.
//
// Step 3 is what makes Dropped one number rather than two: the sender's cumulative drop count
// rides on the next record it can still send.
func TestQueryLogCrossesProcessesAndSurvivesADeadListener(t *testing.T) {
	if testing.Short() {
		t.Skip("acceptance proof starts three processes; skipped in -short")
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	aegisDNS := buildBinary(t, bin, "aegis-dns")
	aegisD := buildBinary(t, bin, "aegisd")
	stub := buildBinary(t, bin, "stub-upstream", "proof")

	// The socket gets its own short directory: sockaddr_un caps a path at 107 bytes, and a
	// t.TempDir() path on a nested scratch root is longer than that. That bound is the reason
	// config refuses a path it cannot bind, not a test convenience.
	runDir := socketDirFor(t, "aegisql", "q.sock", unixgram.PathFits)
	socketPath := filepath.Join(runDir, "q.sock")
	snapDir := filepath.Join(dir, "snap")
	dbPath := filepath.Join(dir, "aegis.db")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}

	// No port is chosen here: every child binds 127.0.0.1:0 and reports the address it took. See
	// listener_address_test.go for why the harness cannot pick one.
	upstream := start(t, "stub-upstream", stub, "-addr", childListenAddr)
	upAddr := waitReportedAddr(t, upstream, "the fixture upstream", stubServing, 1, 10*time.Second)[0]
	waitFor(t, "the fixture upstream to answer", 10*time.Second, func() bool {
		m := new(mdns.Msg)
		m.SetQuestion(controlName, mdns.TypeA)
		c := &mdns.Client{Net: "udp", Timeout: time.Second}
		resp, _, err := c.Exchange(m, upAddr)
		return err == nil && resp.Rcode == mdns.RcodeSuccess && len(resp.Answer) > 0
	})

	// The management plane binds the socket. The directory does not exist yet, which is the
	// compose case where the run volume is created empty.
	mgmtArgs := []string{
		"-addr", childListenAddr,
		"-db", dbPath,
		"-snapshot-dir", snapDir,
		"-token-pepper", "transport-pepper",
		// info, not warn: the line naming the bound port is an Info line, and the test learns the
		// management address from it the way an operator would.
		"-log-level", "info",
		"-query-log-socket", socketPath,
	}
	mgmt := start(t, "aegisd", aegisD, mgmtArgs...)
	mgmtBase := "http://" + waitReportedAddr(t, mgmt, "the management plane", mgmtServing, 1, 20*time.Second)[0]
	waitFor(t, "the management plane's health endpoint", 20*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})
	if _, err := os.Stat(socketPath); err != nil {
		t.Fatalf("aegisd bound no socket at %s: %v", socketPath, err)
	}

	boot := call(t, "POST", mgmtBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "transport-agent",
		"scopes":   []string{"read", "respond", "admin"},
	})
	if boot.status != http.StatusCreated {
		t.Fatalf("bootstrap token: status %d: %s", boot.status, boot.body)
	}
	token, _ := boot.json(t)["secret"].(string)
	if token == "" {
		t.Fatalf("bootstrap response carried no credential: %s", boot.body)
	}

	// A published generation, so the resolver has a live set to answer from. The test is about
	// the transport, so the set is the empty one: every query is allowed and forwarded.
	publish := call(t, "POST", mgmtBase+"/api/v1/publish", token, nil)
	if publish.status != http.StatusOK {
		t.Fatalf("publish: status %d: %s", publish.status, publish.body)
	}

	cfg := map[string]any{
		"snapshot": map[string]any{"dir": snapDir, "poll_interval": "100ms"},
		"dns":      map[string]any{"query_log_socket": socketPath},
		"listeners": []map[string]any{
			{"name": "udp", "address": childListenAddr, "protocol": "udp",
				"udp_size": 1232, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64},
		},
		"upstreams": []map[string]any{{
			"name": "fixture", "address": upAddr, "transport": "udp",
			"pool_size": 2, "timeout": "1s", "weight": 1, "enabled": true,
		}},
		"routes": []map[string]any{{"id": "default", "upstreams": []string{"fixture"}}},
		"log":    map[string]any{"level": "debug", "format": "json"},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgPath := filepath.Join(dir, "aegis-dns.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	resolver := start(t, "aegis-dns", aegisDNS, "-config", cfgPath)

	// One listener, one server: the address below is the one the resolver bound, not one the test
	// picked. Its log is JSON (the shutdown assertions parse it), and the parser reads both formats.
	dnsAddr := waitReportedAddr(t, resolver, "the resolver", servingListeners, 1, 25*time.Second)[0]

	waitFor(t, "the resolver to answer from the published generation", 25*time.Second, func() bool {
		rcode, addrs := polledState(dnsAddr, controlName)
		return rcode == mdns.RcodeSuccess && len(addrs) == 1 && addrs[0] == controlAddr
	})

	// 1. ONE QUERY RECORDED END TO END.
	const recorded = "recorded.synthetic.test."
	before := statsOf(t, mgmtBase, token)
	for i := 0; i < 3; i++ {
		if rcode, _ := answer(t, dnsAddr, recorded, "udp"); rcode != mdns.RcodeSuccess {
			t.Fatalf("query %d of %s: rcode %s", i, recorded, mdns.RcodeToString[rcode])
		}
	}
	// The drainer writes in batches, so the rows land a beat after the answers.
	waitFor(t, "three recorded rows for "+recorded, 15*time.Second, func() bool {
		return queriesNamed(t, mgmtBase, token, recorded) >= 3
	})
	after := statsOf(t, mgmtBase, token)
	gotRows := queriesNamed(t, mgmtBase, token, recorded)
	if gotRows != 3 {
		t.Fatalf("query_log holds %d rows for %s, want 3 — the resolver answered but the record did not cross", gotRows, recorded)
	}
	if after.Total < before.Total+3 {
		t.Fatalf("Stats total %d -> %d after three queries: the recorded rows are not counted", before.Total, after.Total)
	}
	if after.WindowSeconds != 900 {
		t.Fatalf("Stats window_seconds = %d, want 900 for the default window", after.WindowSeconds)
	}
	recordProof(t, "querylog transport: 3 queries answered by the resolver -> 3 rows in query_log -> Stats total %d (was %d), window_seconds=%d",
		after.Total, before.Total, after.WindowSeconds)

	// 2. THE LISTENER DIES. The resolver must keep answering, and must count what it cannot
	// hand over. SIGKILL is deliberate: a graceful stop would remove the socket file, and the
	// restart below would then never exercise the stale-socket path.
	if err := mgmt.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill aegisd: %v", err)
	}
	_, _ = mgmt.cmd.Process.Wait()
	if _, err := os.Stat(socketPath); err != nil {
		t.Fatalf("the socket file vanished with the process; the stale-socket path is not the one being tested: %v", err)
	}

	const afterDeath = "after-death.synthetic.test."
	for i := 0; i < 5; i++ {
		rcode, addrs := answer(t, dnsAddr, afterDeath, "udp")
		if rcode != mdns.RcodeSuccess || len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("query %d with no listener: rcode %s answers %v — the resolver stopped answering when the query log did",
				i, mdns.RcodeToString[rcode], addrs)
		}
	}
	recordProof(t, "querylog transport: 5 queries answered with the listener dead (resolver still answering from the fixture upstream)")

	// 3. THE COUNT SURVIVES THE RESTART. The resolver keeps running; a fresh aegisd binds over
	// the stale socket, receives one more query, and learns the accumulated drop count from the
	// record that carries it.
	restarted := start(t, "aegisd-restarted", aegisD, mgmtArgs...)
	// A fresh :0 bind, so the restarted plane is on a new port and the test follows it. The stale
	// socket path is what this step is about; the port was never part of the claim.
	mgmtBase = "http://" + waitReportedAddr(t, restarted, "the restarted management plane", mgmtServing, 1, 20*time.Second)[0]
	waitFor(t, "the restarted management plane", 20*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})
	const afterReturn = "after-return.synthetic.test."
	if rcode, _ := answer(t, dnsAddr, afterReturn, "udp"); rcode != mdns.RcodeSuccess {
		t.Fatalf("%s after the listener returned: rcode %s", afterReturn, mdns.RcodeToString[rcode])
	}
	waitFor(t, "the query recorded after the restart", 20*time.Second, func() bool {
		return queriesNamed(t, mgmtBase, token, afterReturn) >= 1
	})
	recovered := statsOf(t, mgmtBase, token)
	if recovered.Dropped < 5 {
		t.Fatalf("Stats dropped = %d after five unhanded records, want at least 5: the resolver dropped them silently", recovered.Dropped)
	}
	recordProof(t, "querylog transport: listener killed -> %d records dropped by the resolver -> restarted listener reports dropped=%d in Stats",
		recovered.Dropped, recovered.Dropped)

	// 4. THE RESOLVER'S OWN COUNTER, read from its shutdown line. This is the number the resolver
	// knew about, and it is the one the counter calls Dropped; a Stats number alone could be a
	// receiver-side count that never saw the failures.
	if err := resolver.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("stop the resolver: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- resolver.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the resolver exited with %v on SIGTERM, want a clean stop:\n%s", err, resolver.output())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("the resolver did not stop within 20s:\n%s", resolver.output())
	}
	dropped := shutdownDropped(t, resolver.output())
	if dropped < 5 {
		t.Fatalf("the resolver's own shutdown line reports event_dropped=%d after five unhanded records, want at least 5:\n%s",
			dropped, resolver.output())
	}
	// One line, not five: the warning is interval-limited (10s) so an absent listener does not
	// flood the log that is supposed to show the queries.
	if got := strings.Count(resolver.output(), "query log record not handed over"); got != 1 {
		t.Fatalf("%d drop warnings for 5 failed sends, want exactly 1: the warning must be rate-limited, not per query:\n%s", got, resolver.output())
	}
	recordProof(t, "querylog transport: resolver shutdown line reports event_dropped=%d with the listener absent", dropped)
}

// stats is the subset of the Stats payload these assertions read.
type stats struct {
	Total         int64 `json:"total"`
	Blocked       int64 `json:"blocked"`
	Dropped       int64 `json:"dropped"`
	WindowSeconds int   `json:"window_seconds"`
}

func statsOf(t *testing.T, base, token string) stats {
	t.Helper()
	resp := call(t, "GET", base+"/api/v1/stats", token, nil)
	if resp.status != http.StatusOK {
		t.Fatalf("GET /api/v1/stats: status %d: %s", resp.status, resp.body)
	}
	var s stats
	if err := json.Unmarshal(resp.body, &s); err != nil {
		t.Fatalf("decode stats %q: %v", string(resp.body), err)
	}
	return s
}

// queriesNamed counts the recorded rows for one name, through the same listing endpoint an
// operator would read. "Not there yet" is 0, not a failure: the drainer writes in batches, so
// the row lands some milliseconds after the answer.
func queriesNamed(t *testing.T, base, token, name string) int {
	t.Helper()
	resp := call(t, "GET", base+"/api/v1/queries?name="+name+"&limit=50", token, nil)
	if resp.status != http.StatusOK {
		t.Fatalf("GET /api/v1/queries: status %d: %s", resp.status, resp.body)
	}
	var page struct {
		Queries []map[string]any `json:"queries"`
	}
	if err := json.Unmarshal(resp.body, &page); err != nil {
		t.Fatalf("decode queries %q: %v", string(resp.body), err)
	}
	return len(page.Queries)
}

// shutdownDropped reads event_dropped from the resolver's shutdown log line.
func shutdownDropped(t *testing.T, log string) int64 {
	t.Helper()
	for _, line := range strings.Split(log, "\n") {
		if !strings.Contains(line, "event_dropped") {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if v, ok := entry["event_dropped"].(float64); ok {
			return int64(v)
		}
	}
	t.Fatalf("no shutdown line carrying event_dropped:\n%s", log)
	return 0
}
