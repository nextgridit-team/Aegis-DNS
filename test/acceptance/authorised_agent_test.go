// Package acceptance holds end-to-end proofs that the product does what it is positioned to do,
// driven the way an operator or an authorised agent would drive it: the real binaries, the real
// management surfaces, and a real resolver answering on loopback. Nothing here imports the
// product's internals to reach a result — every step is an HTTP call or a DNS query against a
// process this test started.
//
// It is deliberately outside internal/dns: the data plane must not link storage, and this test links
// the whole world.
package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

const (
	blockedName = "blocked.synthetic.test."
	controlName = "control.synthetic.test."
	// The stub upstream's answer. The control assertion is about THIS address, not merely about
	// NOERROR: "the control name still resolves" is only proved if the answer is the fixture's.
	controlAddr = "192.0.2.7"
)

// ---------------------------------------------------------------------------------------------
// process help

// process is a child of the test. Its output goes to a file rather than a bytes.Buffer because
// the test reads the log while the child is still writing it — that is how the address a child
// bound is learned — and a buffer shared with exec's copying goroutine would be a data race under
// the gate's -race.
type process struct {
	name string
	cmd  *exec.Cmd
	log  string // path of the child's combined stdout and stderr
}

// output reads the child's log as it stands.
func (p *process) output() string {
	b, err := os.ReadFile(p.log)
	if err != nil {
		return ""
	}
	return string(b)
}

func buildBinary(t *testing.T, dir, name string, tags ...string) string {
	t.Helper()
	out := filepath.Join(dir, name)
	args := []string{"build", "-o", out}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	args = append(args, "./cmd/"+name)
	cmd := exec.Command("go", args...)
	cmd.Dir = repoRoot(t)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, b)
	}
	return out
}

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	return filepath.Dir(strings.TrimSpace(string(out)))
}

func start(t *testing.T, name, bin string, args ...string) *process {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), name+".log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log for %s: %v", name, err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start %s: %v", name, err)
	}
	p := &process{name: name, cmd: cmd, log: logPath}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = logFile.Close()
		if t.Failed() {
			t.Logf("---- %s output ----\n%s", name, p.output())
		}
	})
	return p
}

// reachable reports whether an HTTP GET succeeds, without failing the test: it is a readiness
// probe, and "not up yet" is the normal answer for the first few hundred milliseconds.
func reachable(url string) bool {
	resp, err := http.Get(url) //nolint:gosec // loopback address built by the test
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}

func waitFor(t *testing.T, what string, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

// ---------------------------------------------------------------------------------------------
// DNS

// query is the non-fatal form: readiness polling needs "not up yet" to be an answer, not a failure.
func query(addr, name, network string) (int, []string, error) {
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	c := &mdns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		return 0, nil, err
	}
	var out []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			out = append(out, a.A.String())
		}
	}
	return resp.Rcode, out, nil
}

// answer returns the rcode and the A records for one query over one transport, failing the test on
// a transport error: by the time the assertions run, the resolver is expected to be serving.
func answer(t *testing.T, addr, name, network string) (int, []string) {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	c := &mdns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query %s over %s: %v", name, network, err)
	}
	var addrs []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			addrs = append(addrs, a.A.String())
		}
	}
	return resp.Rcode, addrs
}

// polledState is resolveState for a waitFor predicate: an unreachable resolver is "not ready".
func polledState(addr, name string) (int, []string) {
	rcode, addrs, err := query(addr, name, "udp")
	if err != nil {
		return -1, nil
	}
	return rcode, addrs
}

// ---------------------------------------------------------------------------------------------
// HTTP

type response struct {
	status int
	body   []byte
}

func (r response) json(t *testing.T) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(r.body, &v); err != nil {
		t.Fatalf("decode %q: %v", string(r.body), err)
	}
	return v
}

func call(t *testing.T, method, url, token string, body any) response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, rdr)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read: %v", method, url, err)
	}
	return response{status: resp.StatusCode, body: b}
}

// ---------------------------------------------------------------------------------------------

// TestAuthorisedAgentDrivesResolutionOnBothTransports is the product's positioning, executed.
//
// Aegis DNS is a DNS firewall with authorisation for AI operation. That claim is only true if an
// authorised agent can, with no operator in the loop, apply a policy, see it enforced on the
// resolver over both transports, read its own audit record, reverse the change, and be REFUSED by
// a credential that lacks the scope — with the refusal leaving the policy state where it was.
//
// Everything the test relies on is stood up by the test: the resolver, the management plane, the
// upstream, the database, the credential. No network, no operator, no pre-existing state.
//
// Not claimed here: any latency or performance property. This is a correctness proof, and the
// numbers in it are counts of things that happened, not measurements of how fast.
func TestAuthorisedAgentDrivesResolutionOnBothTransports(t *testing.T) {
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

	// No port is chosen here: every child binds 127.0.0.1:0 and reports the address it took. See
	// listener_address_test.go for why the harness cannot pick one.
	snapDir := filepath.Join(dir, "snap")
	dbPath := filepath.Join(dir, "aegis.db")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}

	// 1. The fixture upstream: the control name's address comes from here, so "the control still
	// resolves" cannot be satisfied by the resolver inventing an answer.
	upstream := start(t, "stub-upstream", stub, "-addr", childListenAddr)
	upAddr := waitReportedAddr(t, upstream, "the fixture upstream", stubServing, 1, 10*time.Second)[0]
	waitFor(t, "the fixture upstream to answer", 10*time.Second, func() bool {
		m := new(mdns.Msg)
		m.SetQuestion(controlName, mdns.TypeA)
		c := &mdns.Client{Net: "udp", Timeout: time.Second}
		resp, _, err := c.Exchange(m, upAddr)
		return err == nil && resp.Rcode == mdns.RcodeSuccess && len(resp.Answer) > 0
	})

	// 2. The management plane, with its own database and snapshot directory. It also binds the
	// query-log socket, so the test names a path it owns: the default lives under /run, which a
	// non-root test run cannot create, and a bind failure there is fatal by design.
	qlDir := socketDirFor(t, "aegisql", "q.sock", unixgram.PathFits)
	mgmt := start(t, "aegisd", aegisD,
		"-addr", childListenAddr,
		"-db", dbPath,
		"-snapshot-dir", snapDir,
		"-token-pepper", "acceptance-pepper",
		// info, not warn: the line naming the bound port is an Info line, and the test learns the
		// management address from it the way an operator would.
		"-log-level", "info",
		"-query-log-socket", filepath.Join(qlDir, "q.sock"))
	mgmtBase := "http://" + waitReportedAddr(t, mgmt, "the management plane", mgmtServing, 1, 20*time.Second)[0]
	waitFor(t, "the management plane's health endpoint", 20*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})

	// 3. BOOTSTRAP: the one unauthenticated call, and the thing that makes this a test about
	// authorisation rather than about a test hook. The resulting credential is the agent's.
	boot := call(t, "POST", mgmtBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "acceptance-agent",
		"scopes":   []string{"read", "respond", "admin"},
	})
	if boot.status != http.StatusCreated {
		t.Fatalf("bootstrap token: status %d, want 201: %s", boot.status, boot.body)
	}
	bootJSON := boot.json(t)
	adminToken, _ := bootJSON["secret"].(string)
	adminTokenID, _ := bootJSON["token_id"].(string)
	if adminToken == "" || adminTokenID == "" {
		t.Fatalf("bootstrap response carried no credential: %s", boot.body)
	}
	scopes, _ := bootJSON["scopes"].([]any)
	if len(scopes) != 4 {
		t.Fatalf("bootstrap credential scopes = %v, want read/respond/admin/evidence: %s", scopes, boot.body)
	}

	// 4. APPLY: the agent creates the policy through REST, then asks for a generation.
	create := call(t, "POST", mgmtBase+"/api/v1/policies", adminToken, map[string]any{
		"name":     "acceptance-block",
		"mode":     "enforce",
		"priority": 10,
		"rules": []map[string]any{{
			"pattern": "blocked.synthetic.test",
			"match":   "subdomains",
			"action":  "nxdomain",
		}},
	})
	if create.status != http.StatusCreated {
		t.Fatalf("create policy: status %d, want 201: %s", create.status, create.body)
	}
	policyID, _ := create.json(t)["id"].(string)
	if policyID == "" {
		t.Fatalf("create policy returned no id: %s", create.body)
	}
	t.Logf("policy.create -> %d %s", create.status, create.body)

	// M5: a permanent enforce policy is pending_approval until a second admin decides it. The
	// requester is the bootstrap acceptance agent; the approver is a distinct admin.
	approver := issueToken(t, mgmtBase, adminToken, "acceptance-approver", []string{"read", "admin"})
	list := call(t, "GET", mgmtBase+"/api/v1/approvals?state=pending", adminToken, nil)
	if list.status != http.StatusOK {
		t.Fatalf("list approvals: status %d: %s", list.status, list.body)
	}
	approvalID := ""
	if approvals, ok := list.json(t)["approvals"].([]any); ok {
		for _, raw := range approvals {
			a, _ := raw.(map[string]any)
			if a["object_id"] == policyID {
				approvalID, _ = a["id"].(string)
			}
		}
	}
	if approvalID == "" {
		t.Fatalf("no pending approval for policy %s: %s", policyID, list.body)
	}
	decide := call(t, "POST", mgmtBase+"/api/v1/approvals/"+approvalID+"/decide", approver,
		map[string]any{"approve": true})
	if decide.status != http.StatusOK {
		t.Fatalf("approve policy: status %d, want 200: %s", decide.status, decide.body)
	}
	t.Logf("approval.decide -> %d %s", decide.status, decide.body)

	// Approving the policy publishes, so this explicit call is a no-op on a fresh instance: it
	// reports the generation the approval produced. The assertion below holds that property rather
	// than the coincidence of it being true today.
	publish := call(t, "POST", mgmtBase+"/api/v1/publish", adminToken, nil)
	if publish.status != http.StatusOK {
		t.Fatalf("publish: status %d, want 200: %s", publish.status, publish.body)
	}
	publishJSON := publish.json(t)
	if unchanged, ok := publishJSON["unchanged"].(bool); !ok || !unchanged {
		t.Fatalf("explicit publish after a create = %s, want unchanged:true — every policy mutation publishes, so a second publish has nothing to do; if this ever reports a new generation, publish has become unconditional", publish.body)
	}
	gen1 := int(publishJSON["generation"].(float64))
	t.Logf("generation.publish -> %d %s", publish.status, publish.body)

	// 5. The resolver, as a separate process reading the snapshot directory the management plane
	// wrote. This is the deployment shape: stopping the management plane does not stop resolution.
	cfg := map[string]any{
		"snapshot": map[string]any{"dir": snapDir, "poll_interval": "100ms"},
		"listeners": []map[string]any{
			{"name": "udp", "address": childListenAddr, "protocol": "udp",
				"udp_size": 1232, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64},
			{"name": "tcp", "address": childListenAddr, "protocol": "tcp",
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

	// The two listeners are two servers, so the two :0 entries above take two ports; the serving
	// line lists them in the order the config declares them, which is the only ordering this test
	// relies on. Nothing here chooses either number.
	bound := waitReportedAddr(t, resolver, "the resolver", servingListeners, 2, 25*time.Second)
	dnsAddr := map[string]string{"udp": bound[0], "tcp": bound[1]}

	// 6. OBSERVE. The policy must land on UDP and on TCP, and the control name must still answer
	// with the fixture's address — a block that also breaks the control proves nothing.
	waitFor(t, "the blocked name to become NXDOMAIN", 25*time.Second, func() bool {
		rcode, _ := polledState(dnsAddr["udp"], blockedName)
		return rcode == mdns.RcodeNameError
	})
	for _, network := range []string{"udp", "tcp"} {
		rcode, addrs := answer(t, dnsAddr[network], blockedName, network)
		if rcode != mdns.RcodeNameError {
			t.Fatalf("%s %s: rcode %s, want NXDOMAIN (%s)", network, blockedName, mdns.RcodeToString[rcode], mdns.RcodeToString[mdns.RcodeNameError])
		}
		if len(addrs) != 0 {
			t.Fatalf("%s %s: NXDOMAIN carried answers %v", network, blockedName, addrs)
		}
		rcode, addrs = answer(t, dnsAddr[network], controlName, network)
		if rcode != mdns.RcodeSuccess {
			t.Fatalf("%s %s: rcode %s, want NOERROR — the control name must still resolve", network, controlName, mdns.RcodeToString[rcode])
		}
		if len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("%s %s: answers %v, want [%s] from the fixture upstream", network, controlName, addrs, controlAddr)
		}
		t.Logf("%s: %s -> NXDOMAIN, %s -> NOERROR %v", network, blockedName, controlName, addrs)
	}

	// 7. SEE THE AUDIT RECORD. Not "a row appeared": the entry must name the actor, the action and
	// the policy, and the chain must verify over exactly these entries.
	gatewayEntries := auditEntries(t, mgmtBase, adminToken)
	createEntry := findAudit(gatewayEntries, "policy.create", policyID)
	if createEntry == nil {
		t.Fatalf("no audit entry for policy.create on %s; entries: %v", policyID, auditSummary(gatewayEntries))
	}
	assertAuditEntry(t, createEntry, "acceptance-agent", "policy.create", policyID, "pending_approval")

	verify := call(t, "GET", mgmtBase+"/api/v1/audit/verify", adminToken, nil)
	if verify.status != http.StatusOK {
		t.Fatalf("audit verify: status %d: %s", verify.status, verify.body)
	}
	verifyJSON := verify.json(t)
	if intact, _ := verifyJSON["intact"].(bool); !intact {
		t.Fatalf("audit chain did not verify: %s", verify.body)
	}
	t.Logf("audit.verify -> %d %s", verify.status, verify.body)

	// 8. REVERSE, as the same agent: delete the policy and publish again. The name must resolve,
	// which proves the block came from THIS policy rather than from anything the resolver had
	// cached or from the fixture.
	del := call(t, "DELETE", mgmtBase+"/api/v1/policies/"+policyID, adminToken, map[string]any{"confirm": true})
	if del.status != http.StatusOK && del.status != http.StatusNoContent {
		t.Fatalf("delete policy: status %d, want 200/204: %s", del.status, del.body)
	}
	publish2 := call(t, "POST", mgmtBase+"/api/v1/publish", adminToken, nil)
	if publish2.status != http.StatusOK {
		t.Fatalf("publish after delete: status %d: %s", publish2.status, publish2.body)
	}
	gen2 := int(publish2.json(t)["generation"].(float64))
	if gen2 <= gen1 {
		t.Fatalf("generation after the reversal = %d, want > %d: the reversal must produce a new generation", gen2, gen1)
	}
	waitFor(t, "the reversed name to resolve again", 25*time.Second, func() bool {
		rcode, addrs := polledState(dnsAddr["udp"], blockedName)
		return rcode == mdns.RcodeSuccess && len(addrs) == 1 && addrs[0] == controlAddr
	})
	for _, network := range []string{"udp", "tcp"} {
		rcode, addrs := answer(t, dnsAddr[network], blockedName, network)
		if rcode != mdns.RcodeSuccess || len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("%s %s after reversal: rcode %s answers %v, want NOERROR [%s]", network, blockedName, mdns.RcodeToString[rcode], addrs, controlAddr)
		}
	}
	delEntry := findAudit(auditEntries(t, mgmtBase, adminToken), "policy.delete", policyID)
	if delEntry == nil {
		t.Fatalf("no audit entry for policy.delete on %s", policyID)
	}
	assertAuditEntry(t, delEntry, "acceptance-agent", "policy.delete", policyID, "allowed")

	// 9. REJECTED WRITES. A credential without the scope is refused, and the state does not move:
	// the error alone would be proved by a refusal that still wrote.
	readToken := issueToken(t, mgmtBase, adminToken, "acceptance-reader", []string{"read"})
	before := policyCount(t, mgmtBase, adminToken)
	beforeGen := currentGeneration(t, mgmtBase, adminToken)

	refused := call(t, "POST", mgmtBase+"/api/v1/policies", readToken, map[string]any{
		"name": "should-not-exist", "mode": "enforce", "priority": 1,
		"rules": []map[string]any{{"pattern": "refused.synthetic.test", "match": "subdomains", "action": "nxdomain"}},
	})
	if refused.status != http.StatusForbidden {
		t.Fatalf("read-scoped write: status %d, want 403: %s", refused.status, refused.body)
	}
	refusedJSON := refused.json(t)
	if got, _ := refusedJSON["code"].(string); got != "forbidden" {
		t.Fatalf("read-scoped write code = %q, want \"forbidden\": %s", got, refused.body)
	}
	t.Logf("read-scoped POST /policies -> %d %s", refused.status, refused.body)

	if after := policyCount(t, mgmtBase, adminToken); after != before {
		t.Fatalf("policy count moved after a REFUSED write: %d -> %d", before, after)
	}
	if after := currentGeneration(t, mgmtBase, adminToken); after != beforeGen {
		t.Fatalf("generation moved after a REFUSED write: %d -> %d", beforeGen, after)
	}

	denied := findAuditDenied(auditEntries(t, mgmtBase, adminToken), "policy.create")
	if denied == nil {
		t.Fatalf("the refusal left no denied audit entry: an operator cannot tell an attempt from a success")
	}
	if actor, _ := denied["actor_id"].(string); actor != "acceptance-reader" {
		t.Fatalf("denied entry actor = %q, want the read-scoped agent", actor)
	}

	// 10. The same write with no credential at all: refused, and the state still does not move.
	anon := call(t, "POST", mgmtBase+"/api/v1/policies", "", map[string]any{
		"name": "anon", "mode": "enforce", "priority": 1,
		"rules": []map[string]any{{"pattern": "anon.synthetic.test", "match": "subdomains", "action": "nxdomain"}},
	})
	if anon.status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated write: status %d, want 401: %s", anon.status, anon.body)
	}
	if got, _ := anon.json(t)["code"].(string); got != "unauthenticated" {
		t.Fatalf("unauthenticated write code = %q, want \"unauthenticated\": %s", got, anon.body)
	}
	t.Logf("unauthenticated POST /policies -> %d %s", anon.status, anon.body)
	if after := policyCount(t, mgmtBase, adminToken); after != before {
		t.Fatalf("policy count moved after an unauthenticated write: %d -> %d", before, after)
	}

	// 11. A write the RESPOND scope does not reach: the lattice is read < respond < admin for the
	// management surfaces, and respond alone must not grant a policy write either.
	respondToken := issueToken(t, mgmtBase, adminToken, "acceptance-responder", []string{"read", "respond"})
	respondRefused := call(t, "POST", mgmtBase+"/api/v1/policies", respondToken, map[string]any{
		"name": "respond", "mode": "enforce", "priority": 1,
		"rules": []map[string]any{{"pattern": "respond.synthetic.test", "match": "subdomains", "action": "nxdomain"}},
	})
	if respondRefused.status != http.StatusForbidden {
		t.Fatalf("respond-scoped policy write: status %d, want 403: %s", respondRefused.status, respondRefused.body)
	}
	if after := policyCount(t, mgmtBase, adminToken); after != before {
		t.Fatalf("policy count moved after a respond-scoped refusal: %d -> %d", before, after)
	}

	// 12. The final state: the block is gone, the control answers, and the chain still verifies —
	// the reversals and the refusals are all in it.
	if rcode, addrs := answer(t, dnsAddr["udp"], blockedName, "udp"); rcode != mdns.RcodeSuccess || len(addrs) != 1 {
		t.Fatalf("final %s: rcode %s answers %v, want NOERROR with the fixture address", blockedName, mdns.RcodeToString[rcode], addrs)
	}
	if v := call(t, "GET", mgmtBase+"/api/v1/audit/verify", adminToken, nil); v.status != http.StatusOK {
		t.Fatalf("final audit verify: %d %s", v.status, v.body)
	} else if intact, _ := v.json(t)["intact"].(bool); !intact {
		t.Fatalf("final audit chain did not verify: %s", v.body)
	}
}

// ---------------------------------------------------------------------------------------------
// audit helpers

func auditEntries(t *testing.T, base, token string) []map[string]any {
	t.Helper()
	r := call(t, "GET", base+"/api/v1/audit?limit=100", token, nil)
	if r.status != http.StatusOK {
		t.Fatalf("list audit: status %d: %s", r.status, r.body)
	}
	raw, _ := r.json(t)["entries"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, e := range raw {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func findAudit(entries []map[string]any, action, objectID string) map[string]any {
	for _, e := range entries {
		a, _ := e["action"].(string)
		o, _ := e["object_id"].(string)
		if a == action && o == objectID {
			return e
		}
	}
	return nil
}

func findAuditDenied(entries []map[string]any, action string) map[string]any {
	for _, e := range entries {
		a, _ := e["action"].(string)
		o, _ := e["outcome"].(string)
		if a == action && o == "denied" {
			return e
		}
	}
	return nil
}

func assertAuditEntry(t *testing.T, e map[string]any, actor, action, objectID, outcome string) {
	t.Helper()
	for field, want := range map[string]string{
		"actor_id":  actor,
		"action":    action,
		"object_id": objectID,
		"outcome":   outcome,
	} {
		if got, _ := e[field].(string); got != want {
			t.Fatalf("audit entry %s = %q, want %q: %v", field, got, want, e)
		}
	}
	if id, _ := e["id"].(string); id == "" {
		t.Fatalf("audit entry has no id: %v", e)
	}
	if hash, _ := e["hash"].(string); hash == "" {
		t.Fatalf("audit entry has no hash: %v", e)
	}
	t.Logf("audit: %s %s object=%s actor=%s", action, e["outcome"], objectID, actor)
}

func auditSummary(entries []map[string]any) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		a, _ := e["action"].(string)
		o, _ := e["outcome"].(string)
		id, _ := e["object_id"].(string)
		out = append(out, a+"/"+o+"/"+id)
	}
	return out
}

// ---------------------------------------------------------------------------------------------
// policy and token helpers

func issueToken(t *testing.T, base, adminToken, agent string, scopes []string) string {
	t.Helper()
	r := call(t, "POST", base+"/api/v1/auth/tokens", adminToken, map[string]any{
		"agent_id": agent, "scopes": scopes,
	})
	if r.status != http.StatusCreated {
		t.Fatalf("issue token for %s: status %d: %s", agent, r.status, r.body)
	}
	secret, _ := r.json(t)["secret"].(string)
	if secret == "" {
		t.Fatalf("issued credential for %s carried no secret: %s", agent, r.body)
	}
	return secret
}

func policyCount(t *testing.T, base, token string) int {
	t.Helper()
	r := call(t, "GET", base+"/api/v1/policies?limit=100", token, nil)
	if r.status != http.StatusOK {
		t.Fatalf("list policies: status %d: %s", r.status, r.body)
	}
	raw, _ := r.json(t)["policies"].([]any)
	return len(raw)
}

func currentGeneration(t *testing.T, base, token string) int {
	t.Helper()
	r := call(t, "GET", base+"/api/v1/publish", token, nil)
	if r.status != http.StatusOK {
		t.Fatalf("publish status: status %d: %s", r.status, r.body)
	}
	gen, _ := r.json(t)["generation"].(float64)
	return int(gen)
}
