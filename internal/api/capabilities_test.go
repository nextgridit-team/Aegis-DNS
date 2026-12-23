package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/api"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/mcp"
)

// manifest is the decoded capability payload.
type manifest struct {
	Service         string              `json:"service"`
	ContractVersion string              `json:"contract_version"`
	APIPrefix       string              `json:"api_prefix"`
	Scopes          []string            `json:"scopes"`
	ScopeLattice    map[string][]string `json:"scope_lattice"`
	Routes          []struct {
		Method      string `json:"method"`
		Path        string `json:"path"`
		Scope       string `json:"scope"`
		Public      bool   `json:"public"`
		Destructive bool   `json:"destructive"`
		Idempotent  bool   `json:"idempotent"`
		Summary     string `json:"summary"`
	} `json:"routes"`
	MCPTools []json.RawMessage `json:"mcp_tools"`
}

// TestCapabilitiesManifestMatchesRouter is M3.5 criterion 3: the server states its own
// surface, derived from the same table the router registered, and the contract version it
// reports is the one the OpenAPI document carries. A drift in either direction fails.
func TestCapabilitiesManifestMatchesRouter(t *testing.T) {
	f := newFixture(t)
	code, body, hdr := f.do(t, http.MethodGet, "/api/v1/capabilities", "", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/capabilities = %d, want 200 (%s)", code, truncate(body))
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type = %q, want application/json", ct)
	}

	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("manifest is not JSON: %v (%s)", err, truncate(body))
	}
	if m.Service != "aegisd" {
		t.Errorf("service = %q, want aegisd", m.Service)
	}
	if m.ContractVersion != api.ContractVersion {
		t.Errorf("contract_version = %q, want %q", m.ContractVersion, api.ContractVersion)
	}
	if got := loadOpenAPI(t).Info.Version; got != m.ContractVersion {
		t.Errorf("docs/openapi.json info.version = %q, manifest says %q; one of them is stale", got, m.ContractVersion)
	}
	if m.APIPrefix != "/api/v1" {
		t.Errorf("api_prefix = %q", m.APIPrefix)
	}

	// The authority ladder is read ⊂ respond ⊂ admin (D69(b)); evidence sits outside it:
	// the intake scope implies nothing, not even read, because a submitter must be able to
	// feed without learning what anyone queried. Admin implies it like every mutating
	// surface; that implication is the row the manifest shows, not a fifth rung.
	wantLattice := map[string][]string{
		"read":     {"read"},
		"respond":  {"read", "respond"},
		"admin":    {"read", "respond", "admin", "evidence"},
		"evidence": {"evidence"},
	}
	for scope, want := range wantLattice {
		got := m.ScopeLattice[scope]
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("scope_lattice[%s] = %v, want %v", scope, got, want)
		}
	}
	if len(m.Scopes) != 4 {
		t.Errorf("scopes = %v, want the four declared scopes", m.Scopes)
	}

	// The manifest and the router are the same surface, in both directions.
	routed := map[string]api.RouteInfo{}
	for _, r := range f.server.Routes() {
		routed[r.Method+" "+r.Pattern] = r
	}
	if len(m.Routes) != len(routed) {
		t.Fatalf("manifest declares %d routes, router serves %d", len(m.Routes), len(routed))
	}
	for _, r := range m.Routes {
		key := r.Method + " " + r.Path
		rr, ok := routed[key]
		if !ok {
			t.Errorf("manifest declares %s but the router does not serve it", key)
			continue
		}
		wantScope := rr.Scope
		if r.Scope != wantScope {
			t.Errorf("%s scope = %q, want the declared scope %q", key, r.Scope, wantScope)
		}
		if r.Public != rr.Public || r.Destructive != rr.Destructive || r.Idempotent != rr.Idempotent {
			t.Errorf("%s public/destructive/idempotent = %v/%v/%v, want %v/%v/%v",
				key, r.Public, r.Destructive, r.Idempotent, rr.Public, rr.Destructive, rr.Idempotent)
		}
		if strings.TrimSpace(r.Summary) == "" {
			t.Errorf("%s has no summary; an agent cannot plan from a bare path", key)
		}
		bootstrapIssue := r.Method == "POST" && r.Path == "/api/v1/auth/tokens"
		if rr.Public && r.Destructive && !bootstrapIssue {
			t.Errorf("%s is public and destructive; only the one-time bootstrap issue may be both", key)
		}
	}
	for key := range routed {
		found := false
		for _, r := range m.Routes {
			if r.Method+" "+r.Path == key {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("router serves %s but the manifest omits it", key)
		}
	}

	// The bootstrap issue is the route an agent calls first: it is public only while no
	// token exists, and its declared minimum scope is admin (Appendix R:
	// admin-known-or-bootstrap). The manifest must not flatten it to "public".
	for _, r := range m.Routes {
		if r.Method == "POST" && r.Path == "/api/v1/auth/tokens" {
			if r.Scope != "admin" || !r.Public {
				t.Errorf("bootstrap route = scope %q public %v, want admin/true", r.Scope, r.Public)
			}
		}
	}

	// The manifest names the MCP tools the server actually registers. An empty list while a
	// real client's tools/list returns tools is the defect this check exists to prevent.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode raw manifest: %v", err)
	}
	if got := string(raw["mcp_tools"]); got == "[]" || got == "" {
		t.Fatalf("mcp_tools = %s, want the tools the MCP catalogue registers", got)
	}
	var tools []struct {
		Name        string `json:"name"`
		Scope       string `json:"scope"`
		Destructive bool   `json:"destructive"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw["mcp_tools"], &tools); err != nil {
		t.Fatalf("decode mcp_tools: %v", err)
	}
	if len(tools) != len(mcp.Catalog()) {
		t.Errorf("mcp_tools has %d entries; the MCP catalogue has %d", len(tools), len(mcp.Catalog()))
	}
	byName := map[string]bool{}
	for _, tool := range tools {
		if tool.Name == "" || tool.Description == "" {
			t.Errorf("incomplete mcp_tool entry: %+v", tool)
		}
		byName[tool.Name] = tool.Destructive
	}
	for _, want := range []string{"policies.create", "policies.test", "policies.delete"} {
		if _, ok := byName[want]; !ok {
			t.Errorf("mcp_tools omits %q, which the MCP catalogue registers", want)
		}
	}
	if byName["policies.create"] {
		t.Error("policies.create is marked destructive; creating a policy is not destructive")
	}

	// Destructive is a per-route fact, not a method guess: preview, policy create and the
	// policy probe are reads/creates that leave an existing policy in place.
	for _, r := range m.Routes {
		if r.Method == "POST" && r.Path == "/api/v1/policies/preview" && r.Destructive {
			t.Error("preview is declared destructive; it is an inert read")
		}
		if r.Method == "POST" && r.Path == "/api/v1/policies" && r.Destructive {
			t.Error("policy create is declared destructive; creating a policy is not destructive")
		}
		if r.Method == "POST" && r.Path == "/api/v1/policies/{id}/test" && r.Destructive {
			t.Error("policy test is declared destructive; a probe observes and writes no policy content")
		}
	}
}

// TestFreshTokenIsReadOnlyAndDenialIsAudited is M3 criterion 3 plus M3.5 criterion 4: a
// token issued with no scope is read-only, its admin mutation is refused with a
// machine-readable problem that says what would succeed, and the refusal lands in the
// audit chain naming the token.
func TestFreshTokenIsReadOnlyAndDenialIsAudited(t *testing.T) {
	f := newFixture(t)
	p, err := f.app.Auth.Authenticate(f.adminCtx(), f.tokens["read"])
	if err != nil {
		t.Fatalf("authenticate read token: %v", err)
	}
	if len(p.Scopes) != 1 || p.Scopes[0] != app.ScopeRead {
		t.Fatalf("fresh token scopes = %v, want [read]", p.Scopes)
	}

	code, body, hdr := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["read"],
		policyBody("denied-by-read"))
	if code != http.StatusForbidden {
		t.Fatalf("read token POST /policies = %d, want 403 (%s)", code, truncate(body))
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("content-type = %q, want problem+json", ct)
	}
	var prob struct {
		Code      string `json:"code"`
		Status    int    `json:"status"`
		Need      string `json:"need"`
		Hint      string `json:"hint"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(body, &prob); err != nil {
		t.Fatalf("problem is not JSON: %v (%s)", err, truncate(body))
	}
	if prob.Code != app.CodeForbidden || prob.Status != http.StatusForbidden {
		t.Errorf("problem = %+v, want code forbidden and status 403", prob)
	}
	if prob.Need != string(app.ScopeAdmin) {
		t.Errorf("need = %q, want %q", prob.Need, app.ScopeAdmin)
	}
	if !strings.Contains(prob.Hint, string(app.ScopeAdmin)) {
		t.Errorf("hint = %q, must name the scope that would make the call succeed", prob.Hint)
	}
	if prob.RequestID == "" {
		t.Error("problem has no request_id")
	}

	page, err := f.app.Audit.ListAudit(f.adminCtx(), audit.Filter{})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	var denied *audit.Entry
	for i := range page.Entries {
		e := page.Entries[i]
		if e.Outcome == "denied" && e.TokenID == p.TokenID {
			denied = &page.Entries[i]
			break
		}
	}
	if denied == nil {
		t.Fatalf("no denied audit entry for token %s; entries=%d", p.TokenID, len(page.Entries))
	}
	if denied.ActorID != p.AgentID {
		t.Errorf("denied entry actor = %q, want %q", denied.ActorID, p.AgentID)
	}
	if denied.Action != "policy.create" {
		t.Errorf("denied entry action = %q, want policy.create", denied.Action)
	}
	if denied.Transport != "rest" {
		t.Errorf("denied entry transport = %q, want rest", denied.Transport)
	}
}

// TestEveryRefusalCarriesAHint is the other half of M3.5 criterion 4: the refusal an agent
// is most likely to meet first — a wrong URL — points it at the manifest.
func TestEveryRefusalCarriesAHint(t *testing.T) {
	f := newFixture(t)
	for _, probe := range []struct{ method, path string }{
		{"GET", "/api/v1/no-such-route"},
		{"DELETE", "/healthz"},
	} {
		code, body, _ := f.do(t, probe.method, probe.path, f.tokens["admin"], nil)
		if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s = %d, want 404/405", probe.method, probe.path, code)
		}
		var prob struct {
			Code string `json:"code"`
			Hint string `json:"hint"`
		}
		if err := json.Unmarshal(body, &prob); err != nil {
			t.Fatalf("%s %s body is not JSON: %v", probe.method, probe.path, err)
		}
		if prob.Hint == "" {
			t.Errorf("%s %s code %q has no hint", probe.method, probe.path, prob.Code)
		}
	}
}
