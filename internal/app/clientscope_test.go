package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// twoClients is the fixture deployment: a lab binding and a guest binding, each its own tag.
func twoClients() []config.ClientBinding {
	return []config.ClientBinding{
		{ID: "c-lab", Tag: "lab", Prefixes: []string{"192.0.2.21/32"}},
		{ID: "c-guest", Tag: "guest", Prefixes: []string{"192.0.2.22/32"}},
	}
}

// lastPublishedRules decodes the generation the resolver would serve and returns its rules.
func lastPublishedRules(t *testing.T, h *harness) []policy.Rule {
	t.Helper()
	latest, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("latest generation: %v", err)
	}
	if latest.Generation == 0 {
		t.Fatal("nothing was published")
	}
	raw, err := os.ReadFile(filepath.Join(h.dir, fmt.Sprintf("snapshot-%020d.json", latest.Generation)))
	if err != nil {
		t.Fatalf("read generation %d: %v", latest.Generation, err)
	}
	var file policy.SnapshotFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("decode generation %d: %v", latest.Generation, err)
	}
	return file.Set.Rules
}

// TestScopedPolicyPublishes: a rule scoped to a tag the resolver really binds must publish, and
// the published rule must carry that tag. The compiler works from the tag universe the resolver's
// own configuration declares, so the same policy compiled against an empty universe would be
// refused — which is what makes the bindings, not the policy, the thing under test here.
func TestScopedPolicyPublishes(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	h.activePolicy(t, policy.PolicySpec{
		Name: "scoped-lab", Mode: policy.ModeEnforce, Priority: 50,
		Rules: []policy.Rule{{
			Pattern: "scoped.example.com", Match: policy.MatchExact,
			Action: policy.ActionNXDomain, Clients: []string{"lab"},
		}},
	})
	pub, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish scoped policy: %v", err)
	}
	if pub.Rules != 1 {
		t.Fatalf("published rules = %d, want 1", pub.Rules)
	}
	rules := lastPublishedRules(t, h)
	if got := strings.Join(rules[0].Clients, ","); got != "lab" {
		t.Fatalf("published rule clients = %q, want \"lab\"", got)
	}
}

// TestOneScopedPolicyDoesNotBlockOtherPublishes is the other half of that: an unrelated unscoped
// change must still publish while a scoped policy is live.
func TestOneScopedPolicyDoesNotBlockOtherPublishes(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	h.activePolicy(t, policy.PolicySpec{
		Name: "scoped-lab", Mode: policy.ModeEnforce, Priority: 50,
		Rules: []policy.Rule{{
			Pattern: "scoped.example.com", Match: policy.MatchExact,
			Action: policy.ActionNXDomain, Clients: []string{"lab"},
		}},
	})
	h.activePolicy(t, policy.PolicySpec{
		Name: "unscoped", Mode: policy.ModeEnforce, Priority: 10,
		Rules: []policy.Rule{{Pattern: "other.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
	})
	pub, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish with a scoped policy live: %v", err)
	}
	if pub.Rules != 2 {
		t.Fatalf("published rules = %d, want 2", pub.Rules)
	}
}

// TestTemporaryClientIDsNarrowTheRule: a responder's temporary policy naming one client must
// compile to a rule carrying that client's tag, so the block cannot apply to the client that is not
// having the incident. The narrowing is asserted here at the service boundary and again on the
// compiled snapshot in the ingest tests, because a rule that carries the tag and a compiler that
// drops it would look the same from either side alone.
func TestTemporaryClientIDsNarrowTheRule(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	created, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "one-guest", Mode: policy.ModeEnforce, Priority: 50,
			ClientIDs: []string{"c-guest"},
			Rules:     []policy.Rule{{Pattern: "rescoped.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
		},
		TTL:        time.Hour,
		IncidentID: "INC-SCOPE",
	})
	if err != nil {
		t.Fatalf("temporary create: %v", err)
	}
	if got := strings.Join(created.Spec.ClientIDs, ","); got != "c-guest" {
		t.Fatalf("stored client_ids = %q, want \"c-guest\"", got)
	}
	rules := lastPublishedRules(t, h)
	if len(rules) != 1 {
		t.Fatalf("published %d rules, want 1", len(rules))
	}
	if got := strings.Join(rules[0].Clients, ","); got != "guest" {
		t.Fatalf("published rule clients = %q, want \"guest\": the policy's client_ids were not compiled", got)
	}
}

// TestUnknownClientIDIsRefusedNamingIt: an id nothing binds must be a client error naming the
// id and the ids that exist, and it must not leave a policy row behind — a stored row would be
// compiled on the next publish, which is where the widening would happen.
func TestUnknownClientIDIsRefusedNamingIt(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	_, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "typo", Mode: policy.ModeEnforce, ClientIDs: []string{"guest"},
			Rules: []policy.Rule{{Pattern: "typo.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
		},
		TTL:        time.Hour,
		IncidentID: "INC-SCOPE",
	})
	if err == nil {
		t.Fatal("a policy naming an unbound client id was created")
	}
	if got := app.CodeOf(err); got != app.CodeInvalidArgument {
		t.Fatalf("code = %v, want %v (%v)", got, app.CodeInvalidArgument, err)
	}
	for _, want := range []string{`"guest"`, `"c-lab"`, `"c-guest"`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %s", err, want)
		}
	}
	page, err := h.services.Policies.ListPolicies(h.ctx(h.admin, "GET /api/v1/policies"), app.PolicyFilter{})
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	for _, p := range page.Policies {
		if p.Spec.Name == "typo" {
			t.Fatalf("a refused scoped policy was stored as %s", p.ID)
		}
	}
}

// TestClientIDsRefusedWithoutAResolverConfig: with no client vocabulary the request is still
// refused, and the message says what to configure rather than describing an empty list.
func TestClientIDsRefusedWithoutAResolverConfig(t *testing.T) {
	h := newHarness(t)
	_, err := h.services.Policies.CreateTemporary(respondCtx(t, h), policy.TempPolicySpec{
		PolicySpec: policy.PolicySpec{
			Name: "unconfigured", Mode: policy.ModeEnforce, ClientIDs: []string{"c-guest"},
			Rules: []policy.Rule{{Pattern: "x.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
		},
		TTL:        time.Hour,
		IncidentID: "INC-SCOPE",
	})
	if err == nil {
		t.Fatal("a scoped policy was created on a deployment that declares no clients")
	}
	if !strings.Contains(err.Error(), "resolver") {
		t.Fatalf("error %q does not say where the client vocabulary comes from", err)
	}
}

// TestPreviewSeesTheSameTags: the preview compiles a candidate set, so it must be compiled
// against the same universe or a scoped candidate would preview differently from the way it
// would publish.
func TestPreviewSeesTheSameTags(t *testing.T) {
	h := newHarnessWithClients(t, twoClients())
	if _, err := h.store.RecordQuery(context.Background(), storage.QueryRow{
		At: time.Now().UTC(), ClientID: "192.0.2.21", ClientTag: "lab", Name: "preview.example.com", QType: 1, Rcode: 0,
	}); err != nil {
		t.Fatalf("record query: %v", err)
	}
	preview, err := h.services.Policies.PreviewPolicy(h.ctx(h.admin, "POST /api/v1/policies/preview"), policy.PolicySpec{
		Name: "candidate", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{
			Pattern: "preview.example.com", Match: policy.MatchExact,
			Action: policy.ActionNXDomain, Clients: []string{"lab"},
		}},
	})
	if err != nil {
		t.Fatalf("preview a scoped candidate: %v", err)
	}
	if preview.MatchedQueries != 1 {
		t.Fatalf("preview matched %d queries, want 1", preview.MatchedQueries)
	}
}

// TestUnscopedPublishNeedsNoResolverConfig is the unchanged case: a deployment that names no
// client file publishes unscoped policies exactly as before, and the published rule carries no
// client filter.
func TestUnscopedPublishNeedsNoResolverConfig(t *testing.T) {
	h := newHarness(t)
	h.activePolicy(t, policy.PolicySpec{
		Name: "plain", Mode: policy.ModeEnforce, Priority: 10,
		Rules: []policy.Rule{{Pattern: "plain.example.com", Match: policy.MatchExact, Action: policy.ActionNXDomain}},
	})
	pub, err := h.services.Intelligence.Publish(h.ctx(h.admin, "POST /api/v1/publish"))
	if err != nil {
		t.Fatalf("publish without a resolver config: %v", err)
	}
	if pub.Rules != 1 {
		t.Fatalf("published rules = %d, want 1", pub.Rules)
	}
	if got := lastPublishedRules(t, h)[0].Clients; len(got) != 0 {
		t.Fatalf("unscoped rule carried clients %v", got)
	}
}
