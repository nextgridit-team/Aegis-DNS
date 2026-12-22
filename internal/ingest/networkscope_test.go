package ingest

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// netScopedPolicy inserts a policy the way the services do: the rules carry no network
// filter of their own, and the narrowing lives in the policy's networks column, the
// same arrangement client_ids uses.
func (h *compileHarness) netScopedPolicy(t *testing.T, id, pattern, networks string) {
	t.Helper()
	now := h.clock.Now()
	row := storage.PolicyRow{
		ID: id, Name: id, Mode: "enforce", Priority: 100, State: "active", Version: 1,
		RulesJSON: `[{"pattern":"` + pattern + `","match":"exact","action":"nxdomain"}]`,
		Networks:  networks,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if _, err := h.store.CreatePolicy(context.Background(), row); err != nil {
		t.Fatalf("create policy: %v", err)
	}
}

// answerFrom asks the published generation one question as a source at addr, through
// the real loader, so the assertion is the answer a resolver would give.
func answerFrom(t *testing.T, dir, qname, source string) policy.Evaluation {
	t.Helper()
	loader, err := dns.NewLoader(dir, 8, 256<<20, compilerSemver)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	res := loader.PollOnce(context.Background())
	set := loader.Current()
	if set == nil {
		t.Fatalf("no snapshot loaded: err=%v gen=%d", res.Err, res.Generation)
	}
	addr := netip.Addr{}
	if source != "" {
		addr = netip.MustParseAddr(source)
	}
	return policy.Evaluate(set, policy.MatchInput{QName: qname, QType: 1, QClass: 1, SourceAddr: addr})
}

// TestPolicyNetworksReachTheCompiledRule: the policy-level network scope must survive
// the publish into the rule. A policy narrowed to one network whose rule carries no
// scope would otherwise block every source, and the column would read as applied while
// widening exactly what it was written to narrow.
func TestPolicyNetworksReachTheCompiledRule(t *testing.T) {
	h := newCompileHarness(t)
	h.netScopedPolicy(t, "pol-net", "netscoped.example.com", "203.0.113.0/24")

	res, err := h.compiler("guest", "lab").Compile(context.Background())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	file := decodeSnapshot(t, h.dir, res.Generation)
	if len(file.Set.Rules) != 1 {
		t.Fatalf("compiled %d rules, want 1", len(file.Set.Rules))
	}
	if got := strings.Join(file.Set.Rules[0].Networks, ","); got != "203.0.113.0/24" {
		t.Fatalf("compiled rule networks = %q, want \"203.0.113.0/24\": the policy's networks never reached the rule", got)
	}

	if got := answerFrom(t, h.dir, "netscoped.example.com", "203.0.113.7"); got.Action != policy.ActionNXDomain {
		t.Fatalf("in-scope answer = %s, want nxdomain", got.Action)
	}
	if got := answerFrom(t, h.dir, "netscoped.example.com", "198.51.100.7"); got.Action != policy.ActionAllow {
		t.Fatalf("out-of-scope answer = %s, want allow: the rule applied to a source outside its network", got.Action)
	}
	// The published envelope is the new format: a rule table carrying a network scope
	// cannot be read by a release that predates it, and the version is what tells it.
	if file.FormatVersion != 3 {
		t.Fatalf("published format version = %d, want 3", file.FormatVersion)
	}
}

// TestPublishRefusesAnUnparseableNetworksRow: a stored networks column this build
// cannot parse must refuse the publish naming the policy, not drop the prefix and
// publish the rule unscoped — dropping it would widen a narrowed policy to every
// source, silently, on every later publish.
func TestPublishRefusesAnUnparseableNetworksRow(t *testing.T) {
	h := newCompileHarness(t)
	h.netScopedPolicy(t, "pol-bad", "bad.example.com", "203.0.113.0/24,nonsense")

	if _, err := h.compiler().Compile(context.Background()); err == nil {
		t.Fatal("a publish with an unparseable networks column compiled")
	} else {
		for _, want := range []string{"pol-bad", "networks"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name %q", err, want)
			}
		}
	}
	// And it published nothing: the snapshot directory stays empty, so the resolver
	// keeps serving whatever it last loaded rather than a widened table.
	if got := snapshotFiles(t, h.dir); len(got) != 0 {
		t.Fatalf("a refused publish wrote snapshots: %v", got)
	}
}

// TestCompileWithoutNetworksIsUnchanged: a policy with no network scope compiles to a
// rule with none, exactly as before the column existed.
func TestCompileWithoutNetworksIsUnchanged(t *testing.T) {
	h := newCompileHarness(t)
	h.netScopedPolicy(t, "pol-plain", "plain.example.com", "")

	res, err := h.compiler().Compile(context.Background())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	file := decodeSnapshot(t, h.dir, res.Generation)
	if got := file.Set.Rules[0].Networks; len(got) != 0 {
		t.Fatalf("unscoped rule carried networks %v", got)
	}
	for _, source := range []string{"203.0.113.7", "198.51.100.7", ""} {
		if got := answerFrom(t, h.dir, "plain.example.com", source); got.Action != policy.ActionNXDomain {
			t.Fatalf("unscoped rule answered %s for source %q, want nxdomain everywhere", got.Action, source)
		}
	}
}
