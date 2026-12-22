package acceptance

// The monitor-mode enforcement proof, made the way the platform's other proofs are made:
// three processes, real REST calls, and the answer read off the wire on both transports.
// A monitor policy must never decide an answer - it cannot block a name on its own, and it
// cannot neutralise an enforce policy that blocks the same name. policies.test must not
// stamp verified_blocking on a policy whose rules were never in the rule table.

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

const (
	watchedBlocked = "watch-blocked.synthetic.test."
	watchedAllowed = "watch-allowed.synthetic.test."
)

// TestMonitorPoliciesNeverBlockResolution is the issue's criterion 1 and 2 over the wire:
// two permanent monitor policies and one temporary enforce policy are created through REST,
// and the resolver must answer as though the monitor policies did not exist.
func TestMonitorPoliciesNeverBlockResolution(t *testing.T) {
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

	// The fixture upstream: every name this test asks about resolves to its address, so a
	// name that answers with it is a name nobody blocked.
	upstream := start(t, "stub-upstream", stub, "-addr", childListenAddr)
	upAddr := waitReportedAddr(t, upstream, "the fixture upstream", stubServing, 1, 10*time.Second)[0]
	waitFor(t, "the fixture upstream to answer", 10*time.Second, func() bool {
		m := new(mdns.Msg)
		m.SetQuestion(controlName, mdns.TypeA)
		c := &mdns.Client{Net: "udp", Timeout: time.Second}
		resp, _, err := c.Exchange(m, upAddr)
		return err == nil && resp.Rcode == mdns.RcodeSuccess && len(resp.Answer) > 0
	})

	// The verification socket is the channel policies.test probes through; the query-log
	// socket is named so aegisd does not try to bind under /run.
	sockDir := socketDirFor(t, "aegisverify", "v.sock", unixgram.VerificationPathFits)
	verifySock := filepath.Join(sockDir, "v.sock")
	qlDir := socketDirFor(t, "aegisql", "q.sock", unixgram.PathFits)

	mgmt := start(t, "aegisd", aegisD,
		"-addr", childListenAddr,
		"-db", dbPath,
		"-snapshot-dir", snapDir,
		"-token-pepper", "acceptance-pepper",
		"-log-level", "info",
		"-query-log-socket", filepath.Join(qlDir, "q.sock"),
		"-verify-socket", verifySock,
		"-verify-timeout", "2s")
	mgmtBase := "http://" + waitReportedAddr(t, mgmt, "the management plane", mgmtServing, 1, 20*time.Second)[0]
	waitFor(t, "the management plane's health endpoint", 20*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})

	boot := call(t, "POST", mgmtBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "acceptance-agent",
		"scopes":   []string{"read", "respond", "admin"},
	})
	if boot.status != http.StatusCreated {
		t.Fatalf("bootstrap token: status %d, want 201: %s", boot.status, boot.body)
	}
	admin, haveSecret := boot.json(t)["secret"].(string)
	if !haveSecret || admin == "" {
		t.Fatalf("bootstrap response carried no credential: %s", boot.body)
	}

	// Two monitor policies. Both are named so they sort before every enforce policy this
	// test creates, which is exactly the ordering that let a monitor rule win a
	// (pattern, match) contest before the fix: if the exclusion can be bypassed by naming,
	// these names find it.
	blockWatch := call(t, "POST", mgmtBase+"/api/v1/policies", admin, map[string]any{
		"name": "a-watch-block", "mode": "monitor", "priority": 10,
		"rules": []map[string]any{{
			"pattern": "watch-blocked.synthetic.test", "match": "subdomains", "action": "nxdomain",
		}},
	})
	if blockWatch.status != http.StatusCreated {
		t.Fatalf("create monitor block watcher: status %d, want 201: %s", blockWatch.status, blockWatch.body)
	}
	blockWatchID, haveID := blockWatch.json(t)["id"].(string)
	if !haveID || blockWatchID == "" {
		t.Fatalf("create monitor block watcher returned no id: %s", blockWatch.body)
	}

	allowWatch := call(t, "POST", mgmtBase+"/api/v1/policies", admin, map[string]any{
		"name": "a-watch-allow", "mode": "monitor", "priority": 10,
		"rules": []map[string]any{{
			"pattern": "watch-allowed.synthetic.test", "match": "subdomains", "action": "allow",
		}},
	})
	if allowWatch.status != http.StatusCreated {
		t.Fatalf("create monitor allow watcher: status %d, want 201: %s", allowWatch.status, allowWatch.body)
	}

	// The resolver, serving UDP and TCP from the same published set, with the verification
	// socket the management plane probes through.
	cfg := map[string]any{
		"snapshot": map[string]any{"dir": snapDir, "poll_interval": "100ms"},
		"dns":      map[string]any{"verify_socket": verifySock, "query_log_socket": ""},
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
	bound := waitReportedAddr(t, resolver, "the resolver", servingListeners, 2, 25*time.Second)
	dnsAddr := map[string]string{"udp": bound[0], "tcp": bound[1]}

	// 1. OBSERVE, monitor policies only: the watched name resolves with the fixture's
	// address on both transports, exactly as it would with no monitor policy stored.
	waitFor(t, "the monitor-watched name to resolve", 25*time.Second, func() bool {
		rcode, _ := polledState(dnsAddr["udp"], watchedBlocked)
		return rcode == mdns.RcodeSuccess
	})
	for _, network := range []string{"udp", "tcp"} {
		for _, name := range []string{watchedBlocked, controlName} {
			rcode, addrs := answer(t, dnsAddr[network], name, network)
			if rcode != mdns.RcodeSuccess {
				t.Fatalf("%s %s: rcode %s, want NOERROR — a monitor policy never blocks",
					network, name, mdns.RcodeToString[rcode])
			}
			if len(addrs) != 1 || addrs[0] != controlAddr {
				t.Fatalf("%s %s: answers %v, want [%s] from the fixture upstream",
					network, name, addrs, controlAddr)
			}
		}
		t.Logf("%s: monitor-watched name and control resolve normally", network)
	}

	// 2. policies.test on the monitor policy: it must not claim verified_blocking. The
	// block a probe would report for this pattern belongs to an enforce policy, and none
	// exists yet; the call must answer from the stored state and say why.
	test := call(t, "POST", mgmtBase+"/api/v1/policies/"+blockWatchID+"/test", admin, nil)
	if test.status != http.StatusOK {
		t.Fatalf("policies.test on a monitor policy: status %d, want 200: %s", test.status, test.body)
	}
	testJSON := test.json(t)
	state, haveState := testJSON["state"].(string)
	if haveState && state == "verified_blocking" {
		t.Fatalf("policies.test reported state %s for a monitor policy: its rules are not in the rule table, so nothing it observed was its own block", state)
	}
	detail, haveDetail := testJSON["detail"].(string)
	if !haveDetail || detail == "" {
		t.Fatalf("policies.test returned no detail: the reason a monitor policy verifies nothing belongs in the response, not in the caller's guesswork: %s", test.body)
	}
	t.Logf("policies.test on the monitor policy -> state=%s detail=%s", testJSON["state"], detail)

	// 3. APPLY an enforce policy on the second watched name, created after the monitor
	// policies and named after them. It must block: a monitor allow rule cannot neutralise
	// an enforce block.
	enforce := call(t, "POST", mgmtBase+"/api/v1/policies", admin, map[string]any{
		"name": "z-enforce-watch", "mode": "enforce", "priority": 10,
		"ttl": "30m", "incident_id": "INC-monitor-proof",
		"rules": []map[string]any{{
			"pattern": "watch-allowed.synthetic.test", "match": "subdomains", "action": "nxdomain",
		}},
	})
	if enforce.status != http.StatusCreated {
		t.Fatalf("create temporary enforce policy: status %d, want 201: %s", enforce.status, enforce.body)
	}
	waitFor(t, "the enforced name to answer NXDOMAIN", 25*time.Second, func() bool {
		rcode, _ := polledState(dnsAddr["udp"], watchedAllowed)
		return rcode == mdns.RcodeNameError
	})
	for _, network := range []string{"udp", "tcp"} {
		rcode, addrs := answer(t, dnsAddr[network], watchedAllowed, network)
		if rcode != mdns.RcodeNameError {
			t.Fatalf("%s %s: rcode %s, want NXDOMAIN — the enforce policy blocks, and a monitor allow rule must not neutralise it",
				network, watchedAllowed, mdns.RcodeToString[rcode])
		}
		if len(addrs) != 0 {
			t.Fatalf("%s %s: NXDOMAIN carried answers %v", network, watchedAllowed, addrs)
		}
		rcode, addrs = answer(t, dnsAddr[network], watchedBlocked, network)
		if rcode != mdns.RcodeSuccess {
			t.Fatalf("%s %s: rcode %s, want NOERROR — the monitor policy still does not block",
				network, watchedBlocked, mdns.RcodeToString[rcode])
		}
		if len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("%s %s: answers %v, want [%s] from the fixture upstream",
				network, watchedBlocked, addrs, controlAddr)
		}
		t.Logf("%s: enforced name NXDOMAIN, monitor-watched name still resolves", network)
	}
}
