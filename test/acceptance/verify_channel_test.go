// An authorised agent applies a scoped change through REST, asks the resolver to observe the result,
// sees the observation in the policy's enforcement status AND in the audit chain, reverts, and
// watches the answer change back. Then the negative: with the resolver gone, the same call must say
// so and stamp nothing.
//
// Nothing here imports the product's internals. The resolver is a separate process that builds its
// rule table from a snapshot directory; the management plane is another process that has never held
// a rule table; the only thing between them is a datagram socket the test names itself.
package acceptance

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

const (
	// allowName is the policy's first version: permitted, so the resolver answers with the
	// fixture upstream's address. That gives the revert something observable to return to.
	allowName = "probe.allow.synthetic.test."
	// probeBlocked is what the second version blocks.
	probeBlocked = "probe.blocked.synthetic.test."
)

// TestVerifiedBlockingIsProvenAgainstTheResolver is the two-process proof the claim needs: that a
// policy's verified_blocking describes the resolver's live rule table and not the management
// plane's hopes. The management plane is started with no engine of its own and only a socket path,
// so a verified_blocking that appears in the answer can only have come from the resolver process.
func TestVerifiedBlockingIsProvenAgainstTheResolver(t *testing.T) {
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

	snapDir := filepath.Join(dir, "snap")
	dbPath := filepath.Join(dir, "aegis.db")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}

	// The runtime volume's stand-in. Both handoff sockets live here because a socket that lives
	// where the resolver cannot write is a channel that never opens; the query log's note about
	// connect() needing write permission applies to a path the resolver binds just as much.
	sockDir := socketDirFor(t, "aegisverify", "v.sock", unixgram.VerificationPathFits)
	verifySock := filepath.Join(sockDir, "v.sock")
	queryLogSock := filepath.Join(sockDir, "q.sock")
	t.Logf("verification socket: %s", verifySock)
	t.Logf("query-log socket:    %s", queryLogSock)

	// No port is chosen here. Every child in this file binds 127.0.0.1:0 and the test reads the
	// address back from the child's own report: a number probed with net.Listen and then handed
	// over is free for TCP and busy for UDP, which is a race the harness no longer runs.
	stubProc := start(t, "stub-upstream", stub, "-addr", childListenAddr)
	upAddr := waitReportedAddr(t, stubProc, "the fixture upstream", stubServing, 1, 15*time.Second)[0]
	waitFor(t, "the fixture upstream to answer", 10*time.Second, func() bool {
		m := new(mdns.Msg)
		m.SetQuestion(allowName, mdns.TypeA)
		c := &mdns.Client{Net: "udp", Timeout: time.Second}
		resp, _, err := c.Exchange(m, upAddr)
		return err == nil && resp.Rcode == mdns.RcodeSuccess && len(resp.Answer) > 0
	})

	mgmtProc := start(t, "aegisd", aegisD,
		"-addr", childListenAddr,
		"-db", dbPath,
		"-snapshot-dir", snapDir,
		"-token-pepper", "acceptance-pepper",
		// info, not warn: the address this test dials arrives in the `aegisd serving` line, and a
		// level that hides it would leave the test guessing - which is the thing it stopped doing.
		"-log-level", "info",
		"-query-log-socket", queryLogSock,
		"-verify-socket", verifySock,
		"-verify-timeout", "2s")
	mgmtAddr := waitReportedAddr(t, mgmtProc, "the management plane", mgmtServing, 1, 20*time.Second)[0]
	mgmtBase := "http://" + mgmtAddr
	waitFor(t, "the management plane's health endpoint", 20*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})

	boot := call(t, "POST", mgmtBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "probe-agent",
		"scopes":   []string{"read", "respond", "admin"},
	})
	if boot.status != http.StatusCreated {
		t.Fatalf("bootstrap token: status %d, want 201: %s", boot.status, boot.body)
	}
	agent, _ := boot.json(t)["secret"].(string)
	if agent == "" {
		t.Fatalf("bootstrap carried no credential: %s", boot.body)
	}
	// A credential that may look but not write: the 403 arm below needs a genuine scope refusal,
	// not a malformed request that happens to be rejected.
	reader := issueToken(t, mgmtBase, agent, "probe-reader", []string{"read"})
	approver := issueToken(t, mgmtBase, agent, "probe-approver", []string{"read", "admin"})

	// Version 1 permits the name. It is the version the revert returns to, and it is created first
	// so the revert has a prior version that is not simply "the block again".
	created := call(t, "POST", mgmtBase+"/api/v1/policies", agent, map[string]any{
		"name":     "probe-scope",
		"mode":     "enforce",
		"priority": 10,
		"rules": []map[string]any{{
			"pattern": "probe.allow.synthetic.test", "match": "subdomains", "action": "allow",
		}},
	})
	if created.status != http.StatusCreated {
		t.Fatalf("create policy: status %d, want 201: %s", created.status, created.body)
	}
	policyID, _ := created.json(t)["id"].(string)
	if policyID == "" {
		t.Fatalf("create policy returned no id: %s", created.body)
	}
	approve(t, mgmtBase, agent, approver, policyID, "create")

	// The resolver, started after the first publish so its first load is a real generation. Its
	// listener is configured as 127.0.0.1:0 and the test reads the bound address out of the
	// resolver's own serving line, so there is no port to lose and no retry to write.
	cfg := map[string]any{
		"snapshot": map[string]any{"dir": snapDir, "poll_interval": "100ms"},
		"dns":      map[string]any{"verify_socket": verifySock, "query_log_socket": ""},
		"listeners": []map[string]any{
			{"name": "udp", "address": childListenAddr, "protocol": "udp",
				"udp_size": 1232, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64},
		},
		"upstreams": []map[string]any{{
			"name": "fixture", "address": upAddr, "transport": "udp",
			"pool_size": 2, "timeout": "1s", "weight": 1, "enabled": true,
		}},
		"routes": []map[string]any{{"id": "default", "upstreams": []string{"fixture"}}},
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
	dnsAddr := waitReportedAddr(t, resolver, "the resolver", servingListeners, 1, 15*time.Second)[0]
	waitFor(t, "the resolver's verification socket", 15*time.Second, func() bool {
		fi, err := os.Stat(verifySock)
		return err == nil && fi.Mode()&os.ModeSocket != 0
	})
	waitFor(t, "the permitted name to resolve", 15*time.Second, func() bool {
		rcode, addrs := polledState(dnsAddr, allowName)
		return rcode == mdns.RcodeSuccess && len(addrs) == 1 && addrs[0] == controlAddr
	})

	// 1. APPLY the scoped change: version 2 blocks a name the policy did not touch before.
	updated := call(t, "PUT", mgmtBase+"/api/v1/policies/"+policyID, agent, map[string]any{
		"name":     "probe-scope",
		"mode":     "enforce",
		"priority": 10,
		"rules": []map[string]any{{
			"pattern": "probe.blocked.synthetic.test", "match": "subdomains", "action": "nxdomain",
		}},
	})
	if updated.status != http.StatusOK {
		t.Fatalf("update policy: status %d, want 200: %s", updated.status, updated.body)
	}
	// An edit of an active enforce policy publishes directly: approval guards creation, which is
	// where a policy first becomes active.

	// 2. OBSERVE at the resolver: the change is live in the process that answers DNS, and the name
	// the policy permits still resolves. This is the state the probe is about to describe.
	waitFor(t, "the blocked name to answer NXDOMAIN at the resolver", 15*time.Second, func() bool {
		rcode, _ := polledState(dnsAddr, probeBlocked)
		return rcode == mdns.RcodeNameError
	})
	genBefore := currentGeneration(t, mgmtBase, agent)

	// 3. VERIFY: the management plane asks the resolver and stamps what it observed. Neither value
	// below can be produced by aegisd alone — it holds no rule table, and its own engine is nil.
	answeredBefore, haveAnswered := call(t, "GET", mgmtBase+"/api/v1/stats", reader, nil).json(t)["verify_answered"].(float64)
	if !haveAnswered {
		t.Fatal("stats carries no verify_answered: the probe outcome this test measures is not published")
	}
	tested := call(t, "POST", mgmtBase+"/api/v1/policies/"+policyID+"/test", reader, nil)
	if tested.status != http.StatusOK {
		t.Fatalf("policy test: status %d, want 200: %s", tested.status, tested.body)
	}
	testJSON := tested.json(t)
	t.Logf("policy.test -> %d %s", tested.status, tested.body)
	if state, _ := testJSON["state"].(string); state != "verified_blocking" {
		t.Fatalf("state = %q, want verified_blocking: the resolver observed NXDOMAIN for a name this policy blocks: %s",
			state, tested.body)
	}
	// The verdict the caller just read is countable from the operator's side, beside the two
	// losses: without this number a dashboard shows two ways a probe can fail and no sign that
	// anything was ever probed successfully.
	statsAfterProbe := call(t, "GET", mgmtBase+"/api/v1/stats", reader, nil).json(t)
	answeredAfter, ok := statsAfterProbe["verify_answered"].(float64)
	if !ok {
		t.Fatalf("verify_answered vanished from stats between two reads: %v", statsAfterProbe)
	}
	if answeredAfter <= answeredBefore {
		t.Fatalf("verify_answered = %v after a probe that produced a verdict, want more than the %v it held before it",
			answeredAfter, answeredBefore)
	}
	recordProof(t, "stats: one probe that produced a verdict -> verify_answered %v -> %v", answeredBefore, answeredAfter)
	observed, _ := testJSON["observed"].(map[string]any)
	if observed == nil {
		t.Fatalf("no observation in the answer: %s", tested.body)
	}
	if rcode, _ := observed["rcode"].(float64); int(rcode) != mdns.RcodeNameError {
		t.Fatalf("observed rcode = %v, want %d (NXDOMAIN): %s", observed["rcode"], mdns.RcodeNameError, tested.body)
	}
	genAtProbe, _ := testJSON["generation"].(float64)
	if int(genAtProbe) != genBefore {
		t.Fatalf("observation generation = %v, want the live generation %d", testJSON["generation"], genBefore)
	}

	// 4. THE AUDIT TRAIL holds the probe: same action, same actor, no reason. It is a read.
	entry := auditEntry(t, mgmtBase, reader, "policy.test", policyID)
	if got, _ := entry["actor_id"].(string); got != "probe-reader" {
		t.Fatalf("audit actor = %q, want probe-reader, the credential that probed", got)
	}
	if got, _ := entry["outcome"].(string); got != "allowed" {
		t.Fatalf("audit outcome = %q, want allowed: a probe that ran is not a failure", got)
	}
	if got, _ := entry["reason"].(string); got != "" {
		t.Fatalf("audit reason = %q, want empty: the route takes no body, so a probe has nothing to justify", got)
	}

	// 5. REVERT to version 1 and watch the answer follow. The revert is what makes this a proof
	// about a live rule table rather than about a value written once.
	reverted := call(t, "POST", mgmtBase+"/api/v1/policies/"+policyID+"/revert", agent,
		map[string]any{"version": 1})
	if reverted.status != http.StatusOK {
		t.Fatalf("revert: status %d, want 200: %s", reverted.status, reverted.body)
	}
	waitFor(t, "the reverted policy to release the blocked name", 15*time.Second, func() bool {
		rcode, addrs := polledState(dnsAddr, probeBlocked)
		return rcode == mdns.RcodeSuccess && len(addrs) == 1 && addrs[0] == controlAddr
	})
	t.Logf("after revert: %s answers NOERROR with the fixture address", probeBlocked)

	// A probe after the revert must not claim blocking. The policy now permits, and the answer says
	// so with the resolver's own NOERROR rather than with the stamp it held a moment ago — which is
	// also the proof that nothing was cached.
	reprobe := call(t, "POST", mgmtBase+"/api/v1/policies/"+policyID+"/test", reader, nil)
	if reprobe.status != http.StatusOK {
		t.Fatalf("policy test after revert: status %d: %s", reprobe.status, reprobe.body)
	}
	reprobeJSON := reprobe.json(t)
	t.Logf("policy.test after revert -> %d %s", reprobe.status, reprobe.body)
	if state, _ := reprobeJSON["state"].(string); state == "verified_blocking" {
		t.Fatalf("state = verified_blocking after the policy stopped blocking: the probe must observe, not remember: %s", reprobe.body)
	}
	if observed, _ := reprobeJSON["observed"].(map[string]any); observed != nil {
		if rcode, _ := observed["rcode"].(float64); int(rcode) != mdns.RcodeSuccess {
			t.Fatalf("observed rcode after revert = %v, want 0 (NOERROR): %s", observed["rcode"], reprobe.body)
		}
	}

	// 6. THE DATA PLANE does not wait on the probe channel, measured rather than argued. A caller
	// that sends probes and never reads leaves the resolver with nowhere to put its answers; every
	// query below must still be answered on time, and the resolver must say how many answers it
	// could not deliver.
	//
	// The ceiling is 25 ms against a measured baseline of about 0.2 ms - a hundredfold the signal,
	// which is why it is a ceiling on the slowest of five and not a mean. The two numbers are chosen
	// to bracket the failure they are for: a query path that started waiting on the probe channel
	// would wait for the channel's own clock, and the smallest of those is the resolver's 250 ms
	// ReadGrace (a send that could not be completed would show as its own timeout above that). 25 ms
	// is 10x below the smallest blocking behaviour the channel can produce and 10x-100x above what
	// loopback UDP plus a scheduler hiccup costs on a loaded build machine, so it notices a
	// regression without failing on jitter. A mean would hide one slow query; this is the slowest.
	baseLatency := queryLatency(t, dnsAddr, controlName, 5)
	t.Logf("baseline: 5 queries, slowest %s", baseLatency)
	deaf := deafProber(t, verifySock, 400)
	flooded := queryLatency(t, dnsAddr, controlName, 5)
	t.Logf("with %d unread probe answers queued: 5 queries, slowest %s", 400, flooded)
	deaf.close()
	if flooded > 25*time.Millisecond {
		t.Fatalf("slowest query under a jammed probe channel = %s, want < 25ms (baseline %s, and the "+
			"smallest way the channel can make a query wait is its 250ms read grace): a query must "+
			"never wait on the management plane", flooded, baseLatency)
	}
	// The number above is evidence only if the channel was really jammed while it was taken, and
	// that is asserted from the resolver's own counters in step 7 - not read out here, because the
	// resolver's log is copied by a goroutine only cmd.Wait joins, so reading it while the process
	// runs would race that copier and prove nothing under -race.

	// 7. THE NEGATIVE: the resolver goes away. The stale socket file refuses the connection, which
	// is the same answer an absent socket gives a caller — and it must name what it could not
	// reach, in the answer the agent sees, without writing a verdict.
	gone := call(t, "POST", mgmtBase+"/api/v1/policies", agent, map[string]any{
		"name":     "probe-gone",
		"mode":     "enforce",
		"priority": 11,
		"rules": []map[string]any{{
			"pattern": "gone.synthetic.test", "match": "subdomains", "action": "nxdomain",
		}},
	})
	if gone.status != http.StatusCreated {
		t.Fatalf("create second policy: status %d: %s", gone.status, gone.body)
	}
	goneID, _ := gone.json(t)["id"].(string)
	approve(t, mgmtBase, agent, approver, goneID, "create")

	preOutage := call(t, "GET", mgmtBase+"/api/v1/stats", reader, nil).json(t)
	before, _ := preOutage["verify_failed"].(float64)
	answeredBeforeOutage, haveAnswered := preOutage["verify_answered"].(float64)
	if !haveAnswered {
		t.Fatalf("stats carries no verify_answered before the outage: %v", preOutage)
	}
	if err := resolver.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill resolver: %v", err)
	}
	// cmd.Wait, not Process.Wait: the child's output is copied into the buffer by a goroutine that
	// only cmd.Wait joins, and the log is read below.
	_ = resolver.cmd.Wait()

	unreachable := call(t, "POST", mgmtBase+"/api/v1/policies/"+goneID+"/test", reader, nil)
	if unreachable.status != http.StatusOK {
		t.Fatalf("policy test with no resolver: status %d, want 200 carrying the failure: %s", unreachable.status, unreachable.body)
	}
	failJSON := unreachable.json(t)
	t.Logf("policy.test with no resolver -> %d %s", unreachable.status, unreachable.body)
	if state, _ := failJSON["state"].(string); state != "failed" {
		t.Fatalf("state = %q with no resolver, want failed: %s", state, unreachable.body)
	}
	detail, _ := failJSON["detail"].(string)
	if detail == "" || !strings.Contains(detail, verifySock) {
		t.Fatalf("detail = %q, want it to name the engine it could not reach (%s)", detail, verifySock)
	}
	if failJSON["observed"] != nil {
		t.Fatalf("observation present with no probe run: %s", unreachable.body)
	}
	stored := call(t, "GET", mgmtBase+"/api/v1/policies/"+goneID, reader, nil).json(t)
	enf, _ := stored["enforcement"].(map[string]any)
	if state, _ := enf["state"].(string); state == "verified_blocking" {
		t.Fatalf("stored enforcement = verified_blocking after a probe that could not run: %s", stored)
	}

	// Unavailability is countable, beside the query log's drops, so "nothing was probed" and
	// "nothing could be probed" are distinguishable from a dashboard.
	stats := call(t, "GET", mgmtBase+"/api/v1/stats", reader, nil).json(t)
	failed, _ := stats["verify_failed"].(float64)
	// The presence check is a diagnostic rather than the guard: the inequality below reddens on an
	// omitted field too, because an absent field reads as zero. What this adds is a failure that names
	// the omission instead of reporting a counter as unchanged.
	answeredAfterOutage, haveAnsweredAfter := stats["verify_answered"].(float64)
	if !haveAnsweredAfter {
		t.Fatalf("stats carries no verify_answered after the outage: %v", stats)
	}
	t.Logf("stats after the outage: verify_answered=%v verify_failed=%v verify_dropped=%v query_dropped=%v",
		answeredAfterOutage, failed, stats["verify_dropped"], stats["dropped"])
	if failed <= before {
		t.Fatalf("verify_failed = %v after an unreachable resolver, want more than the %v it held before the probe", failed, before)
	}
	// The exclusivity an operator reads off the dashboard: the failed probe must not have been
	// counted as an answer as well.
	if answeredAfterOutage != answeredBeforeOutage {
		t.Fatalf("verify_answered moved %v -> %v across a probe that produced no verdict",
			answeredBeforeOutage, answeredAfterOutage)
	}
	// A reply the resolver could not hand back is counted on the resolver, which is the process
	// that had nowhere to put it; the management plane cannot see that number and does not pretend
	// to. verify_dropped on this side counts answers that arrived and were unusable — a stale id or
	// a record this build cannot read — which is a different failure and is proved in the protocol
	// package's tests rather than through a second protocol implementation here.
	// The jam the latency figure in step 6 is about, from the resolver's own counters: this line is
	// written when a send the resolver attempted could not be completed, so its presence with a
	// non-zero dropped is the jam happening rather than being assumed. A latency measurement taken
	// on a channel that never jammed measures an idle channel and is decoration.
	jam := lineWith(resolver.output(), "not handed back")
	if jam == "" {
		t.Fatalf("the probe channel was never jammed: the %s slowest query measured in step 6 was "+
			"taken on an idle channel, because the resolver logged no undelivered reply for the "+
			"400 unread probe answers, so the latency figure proves nothing:\n%s",
			flooded, resolver.output())
	}
	answered, dropped, ok := jamCounters(jam)
	if !ok {
		t.Fatalf("the resolver's undelivered-reply line carries no counters to read: %s", jam)
	}
	if dropped == 0 {
		t.Fatalf("the resolver logged an undelivered reply with dropped=0: %s", jam)
	}
	t.Logf("jam: %d answers queued and %d dropped at the first failed send: %s", answered, dropped, jam)

	// 8. THE 403: a credential without write scope cannot change policy state, and the change it
	// attempted leaves nothing behind.
	countBefore := policyCount(t, mgmtBase, reader)
	refused := call(t, "POST", mgmtBase+"/api/v1/policies", reader, map[string]any{
		"name": "should-not-exist", "mode": "enforce", "priority": 1,
		"rules": []map[string]any{{"pattern": "reader.synthetic.test", "match": "subdomains", "action": "nxdomain"}},
	})
	if refused.status != http.StatusForbidden {
		t.Fatalf("read-only create: status %d, want 403: %s", refused.status, refused.body)
	}
	t.Logf("read-only policy.create -> %d %s", refused.status, refused.body)
	if after := policyCount(t, mgmtBase, reader); after != countBefore {
		t.Fatalf("policy count = %d after a refused write, want %d unchanged", after, countBefore)
	}
}

// approve is the second-admin decision a permanent enforce policy needs before it publishes: the
// requester and the approver are distinct credentials, as in the deployment.
func approve(t *testing.T, base, requester, approver, policyID, what string) {
	t.Helper()
	list := call(t, "GET", base+"/api/v1/approvals?state=pending", requester, nil)
	if list.status != http.StatusOK {
		t.Fatalf("list approvals after %s: status %d: %s", what, list.status, list.body)
	}
	id := ""
	if approvals, ok := list.json(t)["approvals"].([]any); ok {
		for _, raw := range approvals {
			a, _ := raw.(map[string]any)
			if a["object_id"] == policyID {
				id, _ = a["id"].(string)
			}
		}
	}
	if id == "" {
		t.Fatalf("no pending approval for policy %s after %s: %s", policyID, what, list.body)
	}
	decided := call(t, "POST", base+"/api/v1/approvals/"+id+"/decide", approver, map[string]any{"approve": true})
	if decided.status != http.StatusOK {
		t.Fatalf("approve after %s: status %d: %s", what, decided.status, decided.body)
	}
}

// auditEntry finds the newest audit entry for one action against one object.
func auditEntry(t *testing.T, base, token, action, objectID string) map[string]any {
	t.Helper()
	q := base + "/api/v1/audit?limit=50&action=" + action + "&object_id=" + objectID
	r := call(t, "GET", q, token, nil)
	if r.status != http.StatusOK {
		t.Fatalf("list audit: status %d: %s", r.status, r.body)
	}
	entries, _ := r.json(t)["entries"].([]any)
	if len(entries) == 0 {
		t.Fatalf("no %s audit entry for %s: %s", action, objectID, r.body)
	}
	entry, _ := entries[0].(map[string]any)
	return entry
}

// queryLatency returns the slowest of n queries, which is what a latency claim has to survive: an
// average hides the one query that waited.
func queryLatency(t *testing.T, addr, name string, n int) time.Duration {
	t.Helper()
	var worst time.Duration
	for i := 0; i < n; i++ {
		start := time.Now()
		rcode, addrs := polledState(addr, name)
		took := time.Since(start)
		if rcode != mdns.RcodeSuccess || len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("query %d during the probe flood: rcode %d answers %v, want NOERROR and %s",
				i, rcode, addrs, controlAddr)
		}
		if took > worst {
			worst = took
		}
	}
	return worst
}

// deafProber is a caller that sends probe-shaped datagrams and never reads the answers. It makes
// the resolver's reply path fail the way an unresponsive management plane would, without a second
// resolver implementation in the test.
type deafSocket struct{ conn *net.UnixConn }

func deafProber(t *testing.T, path string, n int) *deafSocket {
	t.Helper()
	local := &net.UnixAddr{Name: path + ".deaf", Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", local)
	if err != nil {
		t.Fatalf("bind deaf prober: %v", err)
	}
	to := &net.UnixAddr{Name: path, Net: "unixgram"}
	for i := 0; i < n; i++ {
		record := fmt.Sprintf(`{"id":"deaf-%d","deadline":"%s","patterns":["probe.blocked.synthetic.test"],"expected":"nxdomain"}`+"\n",
			i, time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano))
		if _, err := conn.WriteToUnix([]byte(record), to); err != nil {
			t.Fatalf("deaf prober write %d: %v", i, err)
		}
	}
	return &deafSocket{conn: conn}
}

func (d *deafSocket) close() { _ = d.conn.Close() }

// lineWith returns the log line carrying a marker, so a quoted measurement in the test output names
// the counters it refers to instead of paraphrasing them.
func lineWith(log, marker string) string {
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, marker) {
			return line
		}
	}
	return ""
}

// jamCounters reads the resolver's own counters out of a structured log line. The undelivered-reply
// line carries the counters as they stood when the send failed; a test that only asked whether the
// line existed would pass on a resolver that logged a jam it never had, and a latency figure taken
// beside it would be measuring an idle channel.
func jamCounters(line string) (answered, dropped uint64, ok bool) {
	var sawAnswered, sawDropped bool
	for _, field := range strings.Split(line, ",") {
		field = strings.TrimSpace(field)
		switch {
		case strings.HasPrefix(field, `"answered":`):
			answered, sawAnswered = jsonNumber(strings.TrimPrefix(field, `"answered":`))
		case strings.HasPrefix(field, `"dropped":`):
			dropped, sawDropped = jsonNumber(strings.TrimPrefix(field, `"dropped":`))
		}
	}
	return answered, dropped, sawAnswered && sawDropped
}

// jsonNumber reads a bare number out of a structured log field, tolerating the trailing brace the
// last field of a line carries.
func jsonNumber(raw string) (uint64, bool) {
	n, err := strconv.ParseUint(strings.TrimRight(raw, "}"), 10, 64)
	return n, err == nil
}
