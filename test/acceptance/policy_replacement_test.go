package acceptance

// A cached answer must not survive the policy that produced it.
//
// The resolver caches upstream answers, and the cache has no idea which generation was in force
// when a record went in. That is only safe because the policy decision is taken before the cache
// is consulted: a name can be served from cache only if the generation now live still allows it.
// If the order were reversed — cache first, policy second, the obvious optimisation for a hot
// path — an operator's block would be invisible for as long as the cached TTL ran, and the block
// would look applied: the policy reads back as enforced, the generation number moves, and the name
// still resolves. This test holds the order at the operator's surface, over the wire.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

const cachedName = "cached.synthetic.test."

// ttlOf returns the rcode and the TTL of the first answer record. A cache hit is recognised by a
// TTL that has counted down since the record was stored, which is the only difference a client sees
// between an answer from the cache and an answer from upstream — the records are rewritten, not
// re-fetched.
func ttlOf(t *testing.T, addr, name string) (int, uint32) {
	t.Helper()
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	if len(resp.Answer) == 0 {
		return resp.Rcode, 0
	}
	return resp.Rcode, resp.Answer[0].Header().Ttl
}

// TestACachedAnswerDoesNotOutliveThePolicyThatAllowedIt runs the deployment shape the product is
// sold as: a resolver and a management plane as separate processes, a policy applied through REST
// by an authorised agent, and a client asking a name that is already warm in the cache.
func TestACachedAnswerDoesNotOutliveThePolicyThatAllowedIt(t *testing.T) {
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

	upstream := start(t, "stub-upstream", stub, "-addr", childListenAddr)
	upAddr := waitReportedAddr(t, upstream, "the fixture upstream", stubServing, 1, 10*time.Second)[0]

	// The query-log socket lives under /run by default, which a non-root test run cannot create.
	qlDir := socketDirFor(t, "aegisql", "q.sock", unixgram.PathFits)
	mgmt := start(t, "aegisd", aegisD,
		"-addr", childListenAddr,
		"-db", dbPath,
		"-snapshot-dir", snapDir,
		"-token-pepper", "acceptance-pepper",
		"-log-level", "info",
		"-query-log-socket", filepath.Join(qlDir, "q.sock"))
	mgmtBase := "http://" + waitReportedAddr(t, mgmt, "the management plane", mgmtServing, 1, 20*time.Second)[0]
	waitFor(t, "the management plane's health endpoint", 20*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})

	boot := call(t, "POST", mgmtBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "cache-proof-agent",
		"scopes":   []string{"read", "respond", "admin"},
	})
	if boot.status != http.StatusCreated {
		t.Fatalf("bootstrap token: status %d, want 201: %s", boot.status, boot.body)
	}
	adminToken, _ := boot.json(t)["secret"].(string)
	if adminToken == "" {
		t.Fatalf("bootstrap response carried no credential: %s", boot.body)
	}

	// The resolver starts on the snapshot directory before anything has been published into it:
	// there is nothing to enforce yet, and it must serve rather than wait.
	resolver := start(t, "aegis-dns", aegisDNS, "-config", writeResolverConfig(t, dir, snapDir, upAddr))
	bound := waitReportedAddr(t, resolver, "the resolver", servingListeners, 2, 25*time.Second)
	dnsAddr := bound[0]

	// WARM THE CACHE. Two queries a second apart: the first is answered upstream and stored, the
	// second is answered from the store, and its lower TTL is the proof of that. Without this step
	// the test would pass on a resolver with no cache at all.
	waitFor(t, "the name to resolve before any policy exists", 25*time.Second, func() bool {
		rcode, _ := ttlOf(t, dnsAddr, cachedName)
		return rcode == mdns.RcodeSuccess
	})
	firstRCode, firstTTL := ttlOf(t, dnsAddr, cachedName)
	if firstRCode != mdns.RcodeSuccess || firstTTL == 0 {
		t.Fatalf("first query of %s: rcode %s ttl %d, want NOERROR with a TTL", cachedName,
			mdns.RcodeToString[firstRCode], firstTTL)
	}
	time.Sleep(1200 * time.Millisecond)
	secondRCode, secondTTL := ttlOf(t, dnsAddr, cachedName)
	if secondRCode != mdns.RcodeSuccess {
		t.Fatalf("second query of %s: rcode %s, want NOERROR", cachedName, mdns.RcodeToString[secondRCode])
	}
	if secondTTL >= firstTTL {
		t.Fatalf("TTL did not count down between two queries 1.2s apart (%d then %d), so the second "+
			"answer did not come from the cache and this test would not be testing a cached answer",
			firstTTL, secondTTL)
	}
	t.Logf("cached: %s ttl %d then %d", cachedName, firstTTL, secondTTL)

	// APPLY. The name that is warm in the cache is blocked through the management plane, the way an
	// agent does it: create, then a second principal approves, which publishes.
	create := call(t, "POST", mgmtBase+"/api/v1/policies", adminToken, map[string]any{
		"name":     "cache-proof-block",
		"mode":     "enforce",
		"priority": 10,
		"rules": []map[string]any{{
			"pattern": "cached.synthetic.test",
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
	approver := issueToken(t, mgmtBase, adminToken, "cache-proof-approver", []string{"read", "admin"})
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
	t.Logf("approved; generation now %d", currentGeneration(t, mgmtBase, adminToken))

	// OBSERVE, on the same name, still well inside the TTL that was cached above. The block must
	// take effect on the query that follows the policy, not after the cache expires.
	waitFor(t, "the cached name to become NXDOMAIN after the policy was published", 25*time.Second, func() bool {
		rcode, _ := polledState(dnsAddr, cachedName)
		return rcode == mdns.RcodeNameError
	})
	rcode, addrs := answer(t, dnsAddr, cachedName, "udp")
	if rcode != mdns.RcodeNameError || len(addrs) != 0 {
		t.Fatalf("%s: rcode %s, answers %v; want NXDOMAIN and no answers — a cached answer outlived "+
			"the policy that allowed it, so the block is not in force for any client whose answer is warm",
			cachedName, mdns.RcodeToString[rcode], addrs)
	}

	// The block is this name and nothing else: the control name must still answer, from the same
	// resolver, in the same generation.
	controlRCode, controlAddrs := answer(t, dnsAddr, controlName, "udp")
	if controlRCode != mdns.RcodeSuccess || len(controlAddrs) != 1 || controlAddrs[0] != controlAddr {
		t.Fatalf("%s: rcode %s, answers %v; want NOERROR [%s] — the control name must be unaffected "+
			"by a rule that names another name", controlName, mdns.RcodeToString[controlRCode],
			controlAddrs, controlAddr)
	}
	t.Logf("after publish: %s -> NXDOMAIN, %s -> NOERROR %v", cachedName, controlName, controlAddrs)
}

// writeResolverConfig writes a resolver config pointing at snapDir and upAddr. Ports are left to
// the child (see listener_address_test.go), and the whole cache section is spelled out because the
// test depends on caching being on with a TTL long enough to outlive the publish.
func writeResolverConfig(t *testing.T, dir, snapDir, upAddr string) string {
	t.Helper()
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
		"cache":  map[string]any{"max_entries": 1000, "min_ttl": "5s", "max_ttl": "1h", "negative_ttl": "1m"},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	path := filepath.Join(dir, "resolver.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}
