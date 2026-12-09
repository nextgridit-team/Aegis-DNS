package ingest

import (
	"context"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// clientScopedPolicy inserts a policy the way the services do: the rules carry no client
// filter of their own, and the narrowing lives in the policy's client_ids column.
func (h *compileHarness) clientScopedPolicy(t *testing.T, id, pattern, clientIDs string) {
	t.Helper()
	now := h.clock.Now()
	row := storage.PolicyRow{
		ID: id, Name: id, Mode: "enforce", Priority: 100, State: "active", Version: 1,
		RulesJSON: `[{"pattern":"` + pattern + `","match":"exact","action":"nxdomain"}]`,
		ClientIDs: clientIDs,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if _, err := h.store.CreatePolicy(context.Background(), row); err != nil {
		t.Fatalf("create policy: %v", err)
	}
}

// answer asks the published generation one question as a client carrying tag, through the
// real loader, so the assertion is the answer a resolver would give.
func answer(t *testing.T, dir, qname, tag string) policy.Evaluation {
	t.Helper()
	loader, err := dns.NewLoader(dir, 8, 256<<20, compilerSemver)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	// The resolver installs the same tag universe aegisd compiled against, from the same
	// file; a loader without it refuses a scoped snapshot exactly as the compiler would.
	loader.SetClientTags([]string{"guest", "lab", "staff"})
	res := loader.PollOnce(context.Background())
	set := loader.Current()
	if set == nil {
		t.Fatalf("no snapshot loaded: err=%v gen=%d", res.Err, res.Generation)
	}
	return policy.Evaluate(set, policy.MatchInput{QName: qname, QType: 1, QClass: 1, ClientTag: tag})
}

// TestPolicyClientIDsReachTheCompiledRule: client_ids must survive compilation into the rule. A
// block a responder narrowed to one client has to carry that client's tag in the snapshot, or it
// applies to every client; the resolver must then answer differently for the two.
func TestPolicyClientIDsReachTheCompiledRule(t *testing.T) {
	h := newCompileHarness(t)
	h.clientScopedPolicy(t, "pol-guest", "rescoped.example.com", "c-guest")

	res, err := h.compiler("guest", "lab").Compile(context.Background())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	file := decodeSnapshot(t, h.dir, res.Generation)
	if len(file.Set.Rules) != 1 {
		t.Fatalf("compiled %d rules, want 1", len(file.Set.Rules))
	}
	if got := strings.Join(file.Set.Rules[0].Clients, ","); got != "guest" {
		t.Fatalf("compiled rule clients = %q, want \"guest\": the policy's client_ids never reached the rule", got)
	}

	if got := answer(t, h.dir, "rescoped.example.com", "guest"); got.Action != policy.ActionNXDomain {
		t.Fatalf("guest answer = %s, want nxdomain", got.Action)
	}
	// The point of the test: the lab client, named by no part of the policy, must resolve as it
	// did before the policy existed.
	if got := answer(t, h.dir, "rescoped.example.com", "lab"); got.Action == policy.ActionNXDomain {
		t.Fatalf("lab answer = %s: a block scoped to one client applied to another", got.Action)
	}
}

// TestSeveralClientIDsCompileToTheirTags: two ids that map to one tag produce it once, and
// two ids that map to two tags produce both, sorted — the canonical encoding is what the rule
// id is derived from, so order must not depend on the request.
func TestSeveralClientIDsCompileToTheirTags(t *testing.T) {
	h := newCompileHarness(t)
	h.clientScopedPolicy(t, "pol-two", "two.example.com", "c-vpn-b, c-vpn-a, c-lab")

	identity := config.NewClientIdentity([]config.ClientBinding{
		{ID: "c-vpn-a", Tag: "staff", Prefixes: []string{"10.8.0.0/24"}},
		{ID: "c-vpn-b", Tag: "staff", Prefixes: []string{"10.9.0.0/24"}},
		{ID: "c-lab", Tag: "lab", Prefixes: []string{"10.1.0.0/16"}},
	})
	c := NewCompiler(h.store, h.dir, compilerSemver, identity, h.clock.Now)
	res, err := c.Compile(context.Background())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	file := decodeSnapshot(t, h.dir, res.Generation)
	if got := strings.Join(file.Set.Rules[0].Clients, ","); got != "lab,staff" {
		t.Fatalf("clients = %q, want \"lab,staff\"", got)
	}
	if got := answer(t, h.dir, "two.example.com", "staff"); got.Action != policy.ActionNXDomain {
		t.Fatalf("staff answer = %s, want nxdomain", got.Action)
	}
}

// TestCompileRefusesAnUnknownClientID: an id nothing binds must stop the compile rather than
// narrow nothing, because narrowing nothing means blocking everybody.
func TestCompileRefusesAnUnknownClientID(t *testing.T) {
	h := newCompileHarness(t)
	h.clientScopedPolicy(t, "pol-typo", "typo.example.com", "c-guestt")

	_, err := h.compiler("guest", "lab").Compile(context.Background())
	if err == nil {
		t.Fatal("a policy naming an unbound client id compiled")
	}
	for _, want := range []string{"pol-typo", "c-guestt", "c-guest", "c-lab"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %s", err, want)
		}
	}
}

// TestCompileRefusesAScopedRuleWithNoClientVocabulary is the other half of that: a rule
// scoped to a tag this deployment binds nowhere is refused at compile time, naming the tag,
// instead of publishing a rule that can never fire.
func TestCompileRefusesAScopedRuleWithNoClientVocabulary(t *testing.T) {
	h := newCompileHarness(t)
	now := h.clock.Now()
	_, err := h.store.CreatePolicy(context.Background(), storage.PolicyRow{
		ID: "pol-tag", Name: "pol-tag", Mode: "enforce", Priority: 100, State: "active", Version: 1,
		RulesJSON: `[{"pattern":"tag.example.com","match":"exact","action":"nxdomain","clients":["lab"]}]`,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	_, err = h.compiler().Compile(context.Background())
	if err == nil {
		t.Fatal("a rule scoped to an unbound tag compiled")
	}
	if !strings.Contains(err.Error(), "lab") {
		t.Fatalf("error %q does not name the tag", err)
	}
}

// TestCompileWithoutClientIDsIsUnchanged is the no-op case: a policy that declares no scope
// compiles to an unscoped rule, and an unscoped rule matches regardless of client.
func TestCompileWithoutClientIDsIsUnchanged(t *testing.T) {
	h := newCompileHarness(t)
	h.clientScopedPolicy(t, "pol-all", "all.example.com", "")

	res, err := h.compiler("guest", "lab").Compile(context.Background())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	file := decodeSnapshot(t, h.dir, res.Generation)
	if len(file.Set.Rules[0].Clients) != 0 {
		t.Fatalf("clients = %v, want none", file.Set.Rules[0].Clients)
	}
	for _, tag := range []string{"", "guest", "lab"} {
		if got := answer(t, h.dir, "all.example.com", tag); got.Action != policy.ActionNXDomain {
			t.Fatalf("tag %q answer = %s, want nxdomain", tag, got.Action)
		}
	}
}
