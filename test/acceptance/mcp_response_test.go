package acceptance

// The MCP half of the agent-response proof. The existing
// TestAuthorisedAgentDrivesResolutionOnBothTransports proves the incident through REST; this test
// proves the same class of operation through a genuine MCP client — the protocol SDK, over
// Streamable HTTP, against a running aegisd — because "an agent can respond" is a claim about the
// agent's own interface, not about the REST surface behind it.
//
// What is proved here, and why each assertion is the one that matters:
//
//   - A rule scoped to ONE client group takes effect for that group and not for another. The two
//     groups are two real source addresses on loopback (127.0.0.2 and 127.0.0.3), matched by the
//     resolver's own clients[] bindings, so "unaffected" is a resolver decision and not a test
//     shortcut. Without the control, a block that quietly applied to everyone would pass.
//   - The rule expires on its own and the name resolves again with no operator action, which is
//     what separates an incident response from a permanent change.
//   - Exactly one policy.expired event announces it, read back over MCP's events.list. Zero
//     events is a silent expiry; two is a sweeper that repeats.
//   - Administrative rollback of the generation is a separate act by a separate admin principal,
//     and the responder's credential cannot perform it. The prior intended policy is still in
//     force afterwards, so "reverted" cannot mean "everything was removed".
//   - Every step is attributable: actor, action and generation are in the audit chain, and the
//     chain verifies over exactly these entries.
//
// Not claimed: latency, throughput, or the TTL clamp beyond the value used here. Nothing in this
// test reads product internals; every step is an MCP tool call, a REST call for setup, or a DNS
// query against a process the test started.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

const (
	// scopedName is the name the expiring rule blocks; priorName is a name an earlier, permanent
	// policy already blocked. The second one is what makes "the prior intended policy still
	// applies" checkable after a rollback.
	scopedName = "scoped.mcp01.test."
	priorName  = "prior.mcp01.test."

	// Two client groups, as two source addresses the resolver maps to tags.
	groupA = "group-a" // affected
	groupB = "group-b" // unaffected control
	srcA   = "127.0.0.2"
	srcB   = "127.0.0.3"
)

// mcpServing reads the MCP listener's address out of aegisd's own log line, the same way the
// management address is read: the test never chooses a port.
var mcpServing = regexp.MustCompile(`msg"?[=:]"?aegisd MCP over streamable HTTP"?.*?\baddr"?[=:]"?([0-9.]+:[0-9]+)`)

func TestMCPResponderAppliesScopedExpiringRuleAndCannotRevert(t *testing.T) {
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

	// 1. The fixture upstream. The control answers come from here, so "permitted" means the
	// resolver really forwarded, not that it invented NOERROR.
	upstream := start(t, "stub-upstream", stub, "-addr", childListenAddr)
	upAddr := waitReportedAddr(t, upstream, "the fixture upstream", stubServing, 1, 10*time.Second)[0]

	// 2. One configuration file, read by both processes: the resolver binds the two client
	// groups to their source addresses, and the management plane takes the same tag universe
	// from the same file. A second copy of the list in aegisd's own arguments is exactly the
	// drift the product refuses — a tag the resolver answers with is the only tag a policy may
	// name, and an id a policy names is the only id some source resolves to.
	qlDir := socketDirFor(t, "aegismcp01", "q.sock", unixgram.PathFits)
	snapDir := filepath.Join(dir, "snap")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}
	// The expiry leg turns a NXDOMAIN back into an answer, and the resolver's default negative
	// TTL (60s) would keep answering from its own cache long after the rule left the snapshot —
	// the test would then be measuring the cache, not the policy. One second is short enough
	// that every post-restoration query reaches the compiled set.
	cfg := map[string]any{
		"snapshot": map[string]any{"dir": snapDir, "poll_interval": "100ms"},
		"listeners": []map[string]any{
			{"name": "udp", "address": childListenAddr, "protocol": "udp",
				"udp_size": 1232, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64},
			{"name": "tcp", "address": childListenAddr, "protocol": "tcp",
				"udp_size": 1232, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64},
		},
		"clients": []map[string]any{
			{"id": "group-a-binding", "tag": groupA, "prefixes": []string{srcA + "/32"}},
			{"id": "group-b-binding", "tag": groupB, "prefixes": []string{srcB + "/32"}},
		},
		"upstreams": []map[string]any{{
			"name": "fixture", "address": upAddr, "transport": "udp",
			"pool_size": 2, "timeout": "1s", "weight": 1, "enabled": true,
		}},
		"routes": []map[string]any{{"id": "default", "upstreams": []string{"fixture"}}},
		"cache":  map[string]any{"min_ttl": "1s", "max_ttl": "1h", "negative_ttl": "1s"},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgPath := filepath.Join(dir, "aegis-dns.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// 3. The management plane, serving REST and MCP from one process, holding the client
	// vocabulary it was given by the resolver's configuration. Without that file a scoped rule
	// is refused at compile time and the whole incident path is unreachable.
	mgmt := start(t, "aegisd", aegisD,
		"-addr", childListenAddr,
		"-mcp-addr", childListenAddr,
		"-db", filepath.Join(dir, "aegis.db"),
		"-snapshot-dir", snapDir,
		"-token-pepper", "mcp-acceptance-pepper",
		"-expiry-interval", "500ms",
		"-resolver-config", cfgPath,
		"-verify-socket", "",
		"-query-log-socket", filepath.Join(qlDir, "q.sock"),
		"-log-level", "info")
	mgmtBase := "http://" + waitReportedAddr(t, mgmt, "the management plane", mgmtServing, 1, 20*time.Second)[0]
	mcpAddr := waitReportedAddr(t, mgmt, "the MCP listener", mcpServing, 1, 20*time.Second)[0]
	waitFor(t, "the management plane's health endpoint", 20*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})
	t.Logf("management %s, MCP %s (one process)", mgmtBase, mcpAddr)

	// 3. Three principals, because the boundary under test is between them:
	//    admin      - bootstrap, issues credentials, performs the generation rollback;
	//    operator   - read+respond+admin, the on-call agent that applies the temporary rule;
	//    responder  - read+respond only, which is what the product's responder role is.
	// A body with a `ttl` is the respond-scope path on both faces, so the operator's expiring rule
	// below needs only read+respond; a body without one is the permanent create, which needs admin
	// and waits for a second principal's approval. The refused create below is the permanent shape,
	// which is the one this credential cannot reach.
	boot := call(t, "POST", mgmtBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "acceptance-admin", "scopes": []string{"read", "respond", "admin"},
	})
	if boot.status != http.StatusCreated {
		t.Fatalf("bootstrap token: status %d: %s", boot.status, boot.body)
	}
	adminToken, _ := boot.json(t)["secret"].(string)
	if adminToken == "" {
		t.Fatalf("bootstrap returned no secret: %s", boot.body)
	}
	operatorToken := issueToken(t, mgmtBase, adminToken, "acceptance-operator", []string{"read", "respond", "admin"})
	responderToken := issueToken(t, mgmtBase, adminToken, "acceptance-responder", []string{"read", "respond"})
	approverToken := issueToken(t, mgmtBase, adminToken, "acceptance-approver", []string{"read", "admin"})

	adminMCP := mcpSession(t, mcpAddr, adminToken, "admin")
	operatorMCP := mcpSession(t, mcpAddr, operatorToken, "operator")
	responderMCP := mcpSession(t, mcpAddr, responderToken, "responder")

	// 4. The resolver, as its own process, given the same file: its clients[] bindings are what
	// decide which source address carries which tag, so the group boundary under test is the
	// resolver's own decision rather than a value the management plane was told to believe.
	resolver := start(t, "aegis-dns", aegisDNS, "-config", cfgPath)
	bound := waitReportedAddr(t, resolver, "the resolver", servingListeners, 2, 25*time.Second)
	dnsAddr := map[string]string{"udp": bound[0], "tcp": bound[1]}

	// 5. Baseline: both groups resolve the control name through the fixture, so a later NXDOMAIN
	// for one of them is the policy and not a broken lookup path.
	for _, src := range []string{srcA, srcB} {
		for _, network := range []string{"udp", "tcp"} {
			rcode, addrs := answerFrom(t, dnsAddr[network], controlName, network, src)
			if rcode != mdns.RcodeSuccess || len(addrs) != 1 || addrs[0] != controlAddr {
				t.Fatalf("baseline %s from %s over %s: rcode %s answers %v, want NOERROR [%s]",
					controlName, src, network, mdns.RcodeToString[rcode], addrs, controlAddr)
			}
		}
	}

	// 6. A permanent policy that must survive everything the incident does: it is the "prior
	// intended policy" the rollback has to leave in force. It needs a second admin (M5), so the
	// approval dance is the same one an operator performs.
	prior := call(t, "POST", mgmtBase+"/api/v1/policies", adminToken, map[string]any{
		"name": "prior-intended", "mode": "enforce", "priority": 20,
		"rules": []map[string]any{{
			"pattern": strings.TrimSuffix(priorName, "."), "match": "subdomains", "action": "nxdomain",
		}},
	})
	if prior.status != http.StatusCreated {
		t.Fatalf("create prior policy: status %d: %s", prior.status, prior.body)
	}
	priorID, _ := prior.json(t)["id"].(string)
	approvePolicy(t, mgmtBase, adminToken, approverToken, priorID)
	waitFor(t, "the prior policy to block its name", 25*time.Second, func() bool {
		rcode, _ := polledStateFrom(dnsAddr["udp"], priorName, srcA)
		return rcode == mdns.RcodeNameError
	})
	genBefore := currentGeneration(t, mgmtBase, adminToken)
	t.Logf("prior policy %s approved; baseline generation %d", priorID, genBefore)

	// 7. The responder's own catalogue and its limits. A tool the credential cannot use must not
	// be offered, and a refused call must be a structured MCP error rather than a no-op.
	offered := toolNames(t, responderMCP)
	for _, want := range []string{"events.list", "policies.create", "policies.preview", "rules.publish_status"} {
		if !offered[want] {
			t.Errorf("responder was not offered %q; offered: %v", want, offered)
		}
	}
	for _, forbidden := range []string{"rules.revert"} {
		if offered[forbidden] {
			t.Errorf("responder was offered %q, which its credential cannot use", forbidden)
		}
	}

	// Preview is the responder's legitimate read: it plans the change without the authority to
	// make it. The candidate is the same one the operator will apply.
	polBefore := policyCount(t, mgmtBase, adminToken)
	previewErr, preview := mcpCall(t, responderMCP, "policies.preview", map[string]any{
		"name": "preview-only", "mode": "enforce",
		"rules": []map[string]any{{
			"pattern": strings.TrimSuffix(scopedName, "."), "match": "exact",
			"action": "nxdomain", "clients": []string{groupA},
		}},
	})
	if previewErr {
		t.Fatalf("responder preview was refused: %v", preview)
	}
	// The preview is the responder's planning evidence: a rule diff and a collateral verdict, not
	// a promise. A refused preview or an absent diff would leave the responder guessing.
	if _, ok := preview["diff"]; !ok {
		t.Fatalf("preview returned no rule diff: %v", preview)
	}
	if _, ok := preview["collateral_risk"].(bool); !ok {
		t.Fatalf("preview returned no collateral verdict: %v", preview)
	}
	t.Logf("preview: collateral_risk=%v affected_clients=%v", preview["collateral_risk"], preview["affected_clients"])
	if after := policyCount(t, mgmtBase, adminToken); after != polBefore {
		t.Fatalf("preview changed the policy count: %d -> %d", polBefore, after)
	}

	// A write the responder's scope does not reach is refused, and the refusal is a fact in the
	// chain rather than an absence.
	createErr, createBody := mcpCall(t, responderMCP, "policies.create", map[string]any{
		"name": "responder-must-not", "mode": "enforce",
		"rules": []map[string]any{{
			"pattern": strings.TrimSuffix(scopedName, "."), "match": "exact", "action": "nxdomain",
		}},
	})
	if !createErr {
		t.Fatalf("a responder created a policy over MCP: %v", createBody)
	}
	assertMCPError(t, createBody, "forbidden", "admin")
	if after := policyCount(t, mgmtBase, adminToken); after != polBefore {
		t.Fatalf("policy count moved after a REFUSED create: %d -> %d", polBefore, after)
	}
	if after := currentGeneration(t, mgmtBase, adminToken); after != genBefore {
		t.Fatalf("generation moved after a REFUSED create: %d -> %d", genBefore, after)
	}

	// 8. EXPIRY, with no operator action at all: a second temporary rule, a short TTL, and the
	// sweeper's own restoration. This is the half a rollback cannot prove.
	expireGen, expireID := createTemporary(t, operatorMCP, mgmtBase, adminToken, "mcp-incident-b",
		"expiring.mcp01.test.", groupA, "2s", "inc-mcp-02")
	waitFor(t, "the expiring name to be blocked for group-a", 25*time.Second, func() bool {
		rcode, _ := polledStateFrom(dnsAddr["udp"], "expiring.mcp01.test.", srcA)
		return rcode == mdns.RcodeNameError
	})
	deadline := time.Now().Add(40 * time.Second)
	var lastRcode int
	var lastAddrs []string
	for {
		lastRcode, lastAddrs = polledStateFrom(dnsAddr["udp"], "expiring.mcp01.test.", srcA)
		if lastRcode == mdns.RcodeSuccess && len(lastAddrs) == 1 && lastAddrs[0] == controlAddr {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the expiring name never resolved again with no operator action: last rcode %s answers %v (generation %d); snapshots: %s",
				mdns.RcodeToString[lastRcode], lastAddrs, currentGeneration(t, mgmtBase, adminToken), snapshotDigest(t, snapDir))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if gen := currentGeneration(t, mgmtBase, adminToken); gen <= expireGen {
		t.Fatalf("expiry left the generation at %d (applied at %d): the sweep must republish without the expired rule", gen, expireGen)
	}

	// Exactly one policy.expired event for that policy, read back over MCP. Zero would be a
	// silent expiry; more than one is a sweeper that re-announces.
	count := func() int {
		errFlag, page := mcpCall(t, operatorMCP, "events.list", map[string]any{"type": "policy.expired", "limit": 100})
		if errFlag {
			t.Fatalf("events.list: %v", page)
		}
		events, _ := page["events"].([]any)
		n := 0
		for _, raw := range events {
			ev, _ := raw.(map[string]any)
			payload, _ := ev["payload"].(map[string]any)
			if id, _ := payload["policy_id"].(string); id == expireID {
				n++
			}
		}
		return n
	}
	waitFor(t, "one policy.expired event", 30*time.Second, func() bool { return count() >= 1 })
	time.Sleep(3 * 500 * time.Millisecond) // three sweep intervals
	if got := count(); got != 1 {
		t.Fatalf("policy.expired for %s appeared %d times, want exactly 1", expireID, got)
	}
	t.Logf("policy.expired for %s: exactly 1 after three sweep intervals", expireID)

	// 9. APPLY, through MCP, as the operator: an expiring rule scoped to one client group. The
	// TTL is long enough that the rollback below happens first; the expiry leg uses its own rule.
	applyGen, applyID := createTemporary(t, operatorMCP, mgmtBase, adminToken, "mcp-incident-a",
		scopedName, groupA, "10m", "inc-mcp-01")
	if applyGen <= genBefore {
		t.Fatalf("applying the temporary rule left the generation at %d: the block cannot reach the resolver", applyGen)
	}

	// 10. The effect, measured on the resolver: the affected group is blocked on both transports,
	// the unaffected group still resolves, and the prior policy is untouched.
	waitFor(t, "the scoped name to be blocked for group-a", 25*time.Second, func() bool {
		rcode, _ := polledStateFrom(dnsAddr["udp"], scopedName, srcA)
		return rcode == mdns.RcodeNameError
	})
	assertScoped(t, dnsAddr, "while the temporary rule is active", true)
	t.Logf("temporary rule %s active at generation %d", applyID, applyGen)

	// 11. ROLLBACK, by the admin principal and not by the operator or the responder. The
	// responder is refused first: an incident response must not be able to erase the evidence of
	// the state it replaced.
	revertErr, revertBody := mcpCall(t, responderMCP, "rules.revert", map[string]any{"generation": genBefore})
	if !revertErr {
		t.Fatalf("a responder reverted the generation over MCP: %v", revertBody)
	}
	assertMCPError(t, revertBody, "forbidden", "admin")
	if after := currentGeneration(t, mgmtBase, adminToken); after != applyGen {
		t.Fatalf("a REFUSED revert moved the generation: %d -> %d", applyGen, after)
	}

	// The admin now asks for the rollback while the policy that produced the rule is still
	// active. It must be REFUSED: a rollback that leaves a stored policy re-applying the very
	// rule it removed is not a rollback, because the next publish compiles that policy again.
	// The refusal names the policy and the rules it would bring back, and the generation stays
	// where it was.
	revertErr, revertReport := mcpCall(t, adminMCP, "rules.revert", map[string]any{"generation": genBefore})
	if !revertErr {
		t.Fatalf("admin revert succeeded while an active policy would re-apply the removed rule: %v", revertReport)
	}
	assertMCPError(t, revertReport, "revert_blocked_by_policy", "")
	if after := currentGeneration(t, mgmtBase, adminToken); after != applyGen {
		t.Fatalf("a REFUSED revert moved the generation: %d -> %d", applyGen, after)
	}

	// Revoke the policy, then roll back. Both acts are needed and they are different: the policy
	// is what keeps producing the rule, the generation is what the resolver is serving.
	delErr, delBody := mcpCall(t, adminMCP, "policies.delete", map[string]any{"id": applyID})
	if delErr {
		t.Fatalf("revoke the temporary policy: %v", delBody)
	}
	revertErr, revertReport = mcpCall(t, adminMCP, "rules.revert", map[string]any{"generation": genBefore})
	if revertErr {
		t.Fatalf("admin revert refused after the policy was revoked: %v", revertReport)
	}
	toGen, _ := revertReport["to_generation"].(float64)
	if toGen == 0 || int(toGen) == genBefore {
		t.Fatalf("revert reported %v; want a new generation derived from %d", revertReport, genBefore)
	}
	waitFor(t, "the scoped name to resolve again after the rollback", 25*time.Second, func() bool {
		rcode, addrs := polledStateFrom(dnsAddr["udp"], scopedName, srcA)
		return rcode == mdns.RcodeSuccess && len(addrs) == 1 && addrs[0] == controlAddr
	})
	assertScoped(t, dnsAddr, "after the administrative rollback", false)
	t.Logf("generation rollback -> %v", revertReport)

	// The rollback has to SURVIVE the next publish. A publish compiles every stored policy and
	// every feed; if the reverted rule came back, the rollback was a display and not a change.
	pubErr, pubBody := mcpCall(t, adminMCP, "rules.publish", nil)
	if pubErr {
		t.Fatalf("publish after the rollback: %v", pubBody)
	}
	waitFor(t, "the scoped name to stay resolved after a publish following the rollback", 25*time.Second, func() bool {
		rcode, addrs := polledStateFrom(dnsAddr["udp"], scopedName, srcA)
		return rcode == mdns.RcodeSuccess && len(addrs) == 1 && addrs[0] == controlAddr
	})
	assertScoped(t, dnsAddr, "after a publish following the rollback", false)

	// 12. ATTRIBUTION. The chain names the actor, the action and the generation for both the
	// incident and the rollback, and the rollback's reason carries the generation it restored.
	entries := auditEntries(t, mgmtBase, adminToken)
	// The temporary policy's audit entry keys on the policy NAME: CreateTemporary records the op
	// before the row exists, so the name is the identifier it can name.
	createEntry := findAudit(entries, "policy.create_temporary", "mcp-incident-a")
	if createEntry == nil {
		t.Fatalf("no audit entry for the MCP-created temporary policy %s; entries: %v", applyID, auditSummary(entries))
	}
	assertAuditEntry(t, createEntry, "acceptance-operator", "policy.create_temporary", "mcp-incident-a", "allowed")
	if reason, _ := createEntry["reason"].(string); !strings.Contains(reason, "inc-mcp-01") {
		t.Fatalf("the temporary policy's audit reason = %q, want it to name the incident", reason)
	}
	if transport, _ := createEntry["transport"].(string); !strings.HasPrefix(transport, "mcp") {
		t.Fatalf("the temporary policy's audit entry says transport=%q, want an mcp face", transport)
	}
	// The revert entry's object is the generation the operator asked for; the reason names the
	// generation that was actually published, so the two fields carry different facts.
	revertEntry := findAudit(entries, "generation.revert", strconv.Itoa(genBefore))
	if revertEntry == nil {
		t.Fatalf("no audit entry for the revert to generation %d; entries: %v", genBefore, auditSummary(entries))
	}
	assertAuditEntry(t, revertEntry, "acceptance-admin", "generation.revert", strconv.Itoa(genBefore), "allowed")
	if reason, _ := revertEntry["reason"].(string); !strings.Contains(reason, strconv.FormatUint(uint64(toGen), 10)) {
		t.Fatalf("the rollback's audit reason = %q, want it to name the published generation %v", reason, toGen)
	}
	// The refused rollback is a denial, not silence: it carries the same actor and object.
	deniedRevert := findAuditDenied(entries, "generation.revert")
	if deniedRevert == nil {
		t.Fatalf("the refused rollback left no denied audit entry; entries: %v", auditSummary(entries))
	}
	if reason, _ := deniedRevert["reason"].(string); !strings.Contains(reason, applyID) {
		t.Fatalf("the refused rollback's audit reason = %q, want it to name the policy %s that would re-apply the rule", reason, applyID)
	}

	// 13. The final state: the prior intended policy still applies to both groups, the incident
	// names resolve, the responder is still refused, and the chain verifies over all of it.
	for _, src := range []string{srcA, srcB} {
		for _, network := range []string{"udp", "tcp"} {
			if rcode, _ := answerFrom(t, dnsAddr[network], priorName, network, src); rcode != mdns.RcodeNameError {
				t.Fatalf("final %s from %s over %s: rcode %s, want NXDOMAIN (the prior policy must survive the rollback)",
					priorName, src, network, mdns.RcodeToString[rcode])
			}
			if rcode, addrs := answerFrom(t, dnsAddr[network], scopedName, network, src); rcode != mdns.RcodeSuccess || len(addrs) != 1 {
				t.Fatalf("final %s from %s over %s: rcode %s answers %v, want the incident block gone",
					scopedName, src, network, mdns.RcodeToString[rcode], addrs)
			}
		}
	}
	verify := call(t, "GET", mgmtBase+"/api/v1/audit/verify", adminToken, nil)
	if verify.status != http.StatusOK {
		t.Fatalf("audit verify: status %d: %s", verify.status, verify.body)
	}
	if intact, _ := verify.json(t)["intact"].(bool); !intact {
		t.Fatalf("audit chain did not verify after the MCP incident: %s", verify.body)
	}
}

// ---------------------------------------------------------------------------------------------
// MCP client

// mcpSession connects a real MCP client to aegisd over Streamable HTTP with a bearer credential.
// The SDK is the same one the server is built on, so this is a protocol client rather than a
// hand-rolled JSON-RPC caller.
func mcpSession(t *testing.T, addr, token, label string) *sdk.ClientSession {
	t.Helper()
	tr := &sdk.StreamableClientTransport{
		Endpoint:   "http://" + addr + "/",
		HTTPClient: &http.Client{Transport: &bearerRoundTrip{token: token}},
	}
	client := sdk.NewClient(&sdk.Implementation{Name: "acceptance-" + label, Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	sess, err := client.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatalf("mcp connect as %s: %v", label, err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

// bearerRoundTrip is how a credential reaches the MCP session: the transport has no token field,
// and a bearer header on every request is what an HTTP agent does.
type bearerRoundTrip struct{ token string }

func (b *bearerRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// mcpCall invokes one tool and returns whether the result is an error plus the decoded body.
func mcpCall(t *testing.T, sess *sdk.ClientSession, name string, args map[string]any) (bool, map[string]any) {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("tools/call %s: %v", name, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("tools/call %s returned no content", name)
	}
	text, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("tools/call %s: content is %T, want text", name, res.Content[0])
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(text.Text), &body); err != nil {
		t.Fatalf("tools/call %s: body is not JSON: %v (%s)", name, err, text.Text)
	}
	return res.IsError, body
}

// toolNames lists the tools the session's credential is offered.
func toolNames(t *testing.T, sess *sdk.ClientSession) map[string]bool {
	t.Helper()
	res, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	out := map[string]bool{}
	for _, tl := range res.Tools {
		out[tl.Name] = true
	}
	return out
}

// assertMCPError checks the structured body of a refused tool call: the same vocabulary the REST
// problem+json uses, so an agent switching faces does not relearn the taxonomy.
func assertMCPError(t *testing.T, body map[string]any, code, need string) {
	t.Helper()
	raw, _ := body["error"].(map[string]any)
	if raw == nil {
		t.Fatalf("refused call carried no error object: %v", body)
	}
	if got, _ := raw["code"].(string); got != code {
		t.Fatalf("error code = %q, want %q: %v", got, code, body)
	}
	if need != "" {
		if got, _ := raw["need"].(string); got != need {
			t.Fatalf("error need = %q, want %q: %v", got, need, body)
		}
	}
}

// ---------------------------------------------------------------------------------------------
// incident helpers

// createTemporary applies an expiring, client-scoped rule through MCP and returns the generation
// it published and the policy id.
func createTemporary(t *testing.T, sess *sdk.ClientSession, base, adminToken, name, pattern, tag, ttl, incident string) (int, string) {
	t.Helper()
	before := currentGeneration(t, base, adminToken)
	errFlag, body := mcpCall(t, sess, "policies.create", map[string]any{
		"name": name, "mode": "enforce", "priority": 30,
		"ttl": ttl, "incident_id": incident, "reason": "release acceptance " + incident,
		"rules": []map[string]any{{
			"pattern": strings.TrimSuffix(pattern, "."), "match": "exact",
			"action": "nxdomain", "clients": []string{tag},
		}},
	})
	if errFlag {
		t.Fatalf("policies.create %s: %v", name, body)
	}
	id, _ := body["id"].(string)
	if id == "" {
		t.Fatalf("policies.create returned no id: %v", body)
	}
	if exp, _ := body["expires_at"].(string); exp == "" {
		t.Fatalf("policies.create with ttl=%s returned no expires_at: %v", ttl, body)
	}
	after := currentGeneration(t, base, adminToken)
	if after <= before {
		t.Fatalf("%s published generation %d, want > %d", name, after, before)
	}
	return after, id
}

// assertScoped is the whole content of "scoped to one client group": the affected source is
// blocked on both transports while the unaffected source still resolves through the fixture, and
// the prior policy blocks its own name for both.
func assertScoped(t *testing.T, dnsAddr map[string]string, when string, blocked bool) {
	t.Helper()
	for _, network := range []string{"udp", "tcp"} {
		rcode, addrs := answerFrom(t, dnsAddr[network], scopedName, network, srcA)
		if blocked {
			if rcode != mdns.RcodeNameError || len(addrs) != 0 {
				t.Fatalf("%s %s from the affected group: rcode %s answers %v, want NXDOMAIN",
					when, network, mdns.RcodeToString[rcode], addrs)
			}
		} else if rcode != mdns.RcodeSuccess || len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("%s %s from the affected group: rcode %s answers %v, want NOERROR [%s]",
				when, network, mdns.RcodeToString[rcode], addrs, controlAddr)
		}
		rcode, addrs = answerFrom(t, dnsAddr[network], scopedName, network, srcB)
		if rcode != mdns.RcodeSuccess || len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("%s %s from the UNAFFECTED group: rcode %s answers %v, want NOERROR [%s] — the rule must be scoped",
				when, network, mdns.RcodeToString[rcode], addrs, controlAddr)
		}
		if rcode, _ := answerFrom(t, dnsAddr[network], priorName, network, srcA); rcode != mdns.RcodeNameError {
			t.Fatalf("%s %s: the prior policy's name answered %s, want NXDOMAIN",
				when, network, mdns.RcodeToString[rcode])
		}
	}
}

// answerFrom queries as a specific source address, so the resolver's clients[] binding decides
// the client tag. Without the local address every query would arrive from 127.0.0.1 and "one
// client group" would be untestable.
func answerFrom(t *testing.T, addr, name, network, src string) (int, []string) {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	c := &mdns.Client{Net: network, Timeout: 3 * time.Second}
	ip := net.ParseIP(src)
	if ip == nil {
		t.Fatalf("source address %q is not an IP", src)
	}
	if network == "udp" {
		c.Dialer = &net.Dialer{LocalAddr: &net.UDPAddr{IP: ip}}
	} else {
		c.Dialer = &net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}}
	}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query %s as %s over %s: %v", name, src, network, err)
	}
	var addrs []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			addrs = append(addrs, a.A.String())
		}
	}
	return resp.Rcode, addrs
}

// polledStateFrom is answerFrom's non-fatal form for a waitFor predicate.
func polledStateFrom(addr, name, src string) (int, []string) {
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	c := &mdns.Client{Net: "udp", Timeout: time.Second,
		Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(src)}}}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		return -1, nil
	}
	var addrs []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			addrs = append(addrs, a.A.String())
		}
	}
	return resp.Rcode, addrs
}

// approvePolicy runs the M5 approval for a permanent policy: a second admin decides, and the
// decision publishes.
func approvePolicy(t *testing.T, base, adminToken, approverToken, policyID string) {
	t.Helper()
	list := call(t, "GET", base+"/api/v1/approvals?state=pending", adminToken, nil)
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
	decide := call(t, "POST", base+"/api/v1/approvals/"+approvalID+"/decide", approverToken,
		map[string]any{"approve": true})
	if decide.status != http.StatusOK {
		t.Fatalf("approve policy: status %d: %s", decide.status, decide.body)
	}
}

// snapshotDigest names every published snapshot and how many rules each holds, for a failure
// message: "the resolver still blocks" is unhelpful without knowing whether a new generation was
// written and what it contains.
func snapshotDigest(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err.Error()
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "snapshot-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			out = append(out, name+": "+err.Error())
			continue
		}
		var doc struct {
			Set struct {
				Generation uint64 `json:"generation"`
				Rules      []any  `json:"rules"`
			} `json:"set"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			out = append(out, name+": bad json")
			continue
		}
		out = append(out, fmt.Sprintf("%s(gen=%d,rules=%d)", name, doc.Set.Generation, len(doc.Set.Rules)))
	}
	return strings.Join(out, " ")
}
