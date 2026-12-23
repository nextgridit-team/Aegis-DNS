package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// fixture is a real service layer over a temp store: the same wiring aegisd builds, minus
// the listeners. A test that used a fake here would prove nothing about the tools.
type fixture struct {
	svcs   *app.Services
	store  *storage.Store
	server *Server
	tokens map[string]string // label -> secret
	bus    *events.Bus
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := func() time.Time { return time.Now().UTC() }
	comp := ingest.NewCompiler(store, t.TempDir(), "0.1.0", config.ClientIdentity{}, now)
	manager := auth.NewManager(store, "", now)
	adapters := func(feed storage.Feed, body io.Reader) (intelligence.Adapter, error) {
		return intelligence.NewHosts(body, intelligence.Source{ID: feed.Name}), nil
	}
	bus := events.NewBus(256)
	svcs, err := app.New(app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store,
		Tokens: store, System: store, Publisher: comp, Auth: manager,
		Syncer:    ingest.NewSyncer(store, ingest.NewFetcher("0.1.0"), adapters, now),
		Approvals: store,
		Webhooks:  store,
		Evidence:  store,
		Bus:       bus, Now: now, CompilerVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("services: %v", err)
	}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	if os.Getenv("MCP_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	f := &fixture{svcs: svcs, store: store, bus: bus, tokens: map[string]string{},
		server: New(svcs, Options{Log: log})}
	t.Cleanup(f.server.Close)

	// Bootstrap from loopback, exactly as a first-run agent does over stdio.
	boot := app.WithRemoteIP(ctx, netip.MustParseAddr("127.0.0.1"))
	admin, err := svcs.Auth.IssueToken(boot, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	f.tokens["admin"] = admin.Secret
	adminP, err := svcs.Auth.Authenticate(ctx, admin.Secret)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	adminCtx := app.WithPrincipal(ctx, adminP)

	for label, scopes := range map[string][]app.Scope{
		"read": {app.ScopeRead}, "respond": {app.ScopeRespond},
	} {
		issued, err := svcs.Auth.IssueToken(adminCtx, app.TokenRequest{AgentID: "fixture-" + label, Scopes: scopes})
		if err != nil {
			t.Fatalf("issue %s: %v", label, err)
		}
		f.tokens[label] = issued.Secret
	}
	return f
}

func (f *fixture) principal(t *testing.T, label string) app.Principal {
	t.Helper()
	// Authenticate with the transport already stamped: a principal carries the transport it
	// was resolved on, and that is what the audit entry records.
	ctx := transportFacts(context.Background(), "mcp-stdio", "tools/call test", "127.0.0.1")
	p, err := f.svcs.Auth.Authenticate(ctx, f.tokens[label])
	if err != nil {
		t.Fatalf("authenticate %s: %v", label, err)
	}
	return p
}

func (f *fixture) ctx(t *testing.T, label string) context.Context {
	t.Helper()
	return app.WithPrincipal(context.Background(), f.principal(t, label))
}

// toolCtx is the context a tool receives in production: identity, transport and call facts
// already stamped. A test that passed a bare principal context would not see the transport
// an audit entry records, which is half the point of the entry.
func (f *fixture) toolCtx(t *testing.T, label string, tl *tool) context.Context {
	t.Helper()
	return toolContext(context.Background(), tl, f.principal(t, label), "127.0.0.1")
}

// serviceMethods lists every exported method of every service interface, as
// "Service.Method". It reflects over the real *app.Services type, so a method added to the
// service layer shows up here without anyone remembering to update this test.
func serviceMethods() []string {
	v := reflect.TypeOf(app.Services{})
	var out []string
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Type.Kind() != reflect.Interface {
			continue
		}
		for j := 0; j < f.Type.NumMethod(); j++ {
			out = append(out, f.Name+"."+f.Type.Method(j).Name)
		}
	}
	sort.Strings(out)
	return out
}

// notTools are the service methods that deliberately have no tool. Everything else must.
//
//   - Authenticate and Authorize are how a transport establishes and checks a caller. They
//     take a credential or a Principal as an argument: exposing them would let an agent
//     authenticate as somebody else, which is the one thing a transport must never do.
//   - Events.Subscribe returns a live stream handle. A subscription is a session's
//     relationship with a transport (resources/subscribe), not a request an agent makes,
//     and ListEvents is the read that backs the same bus.
//   - Idempotency.Save and Replay are the mutation wrapper's own bookkeeping: an agent sends
//     an Idempotency-Key with the call it is retrying, and the wrapper stores and replays the
//     result. Exposing them would let a caller write somebody else's replay entry.
var notTools = map[string]string{
	"Auth.Authenticate":  "transport credential resolution, not an agent operation",
	"Auth.Authorize":     "internal scope check, not an agent operation",
	"Events.Subscribe":   "stream handle behind resources/subscribe, not a tool call",
	"Idempotency.Save":   "mutation-wrapper bookkeeping; the caller supplies the key with its call",
	"Idempotency.Replay": "mutation-wrapper bookkeeping; the caller supplies the key with its call",
	// The MCP transport sends no Idempotency-Key: a retried tool call is a second call, not a
	// replay. What keeps that survivable is the service's own refusal of a duplicate policy name
	// (409), so the gap is closed where the operation is, not by handing an agent the wrapper.
	"Idempotency.Begin":    "bookkeeping for a key this transport never sends; a retried tool call is a second call",
	"Idempotency.Complete": "bookkeeping for a key this transport never sends; a retried tool call is a second call",
	"Idempotency.Abandon":  "bookkeeping for a key this transport never sends; a retried tool call is a second call",
}

// coveredByTool are service methods with no tool of their own because a tool reaches them
// through a shape switch on the same route: one route, one tool, and the service picks the
// method from the body. Each entry names the tool that covers it, and
// TestToolsReachTheirCoveredMethods demonstrates the claim by calling that tool — an
// exemption nobody can demonstrate is the omission the 1:1 rule exists to catch.
var coveredByTool = map[string]string{
	"Policies.CreateTemporary": "policies.create",
	"Policies.PreviewDelete":   "policies.preview",
	"Policies.PreviewRevert":   "policies.preview",
}

// TestEveryServiceMethodHasExactlyOneTool is the 1:1 contract in both directions.
func TestEveryServiceMethodHasExactlyOneTool(t *testing.T) {
	covered := map[string]string{} // service method -> tool
	for _, tl := range Catalog() {
		if prev, dup := covered[tl.Service]; dup {
			t.Errorf("tools %q and %q both claim %s: a tool must be one service call", prev, tl.Name, tl.Service)
		}
		covered[tl.Service] = tl.Name
	}

	methods := serviceMethods()
	for _, m := range methods {
		name, ok := covered[m]
		if _, exempt := notTools[m]; exempt {
			if ok {
				t.Errorf("%s is exempt from having a tool but tool %q claims it", m, name)
			}
			continue
		}
		if covering, isCovered := coveredByTool[m]; isCovered {
			found := false
			for _, tl := range Catalog() {
				if tl.Name == covering {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s is declared covered by tool %q, which the catalogue does not hold", m, covering)
			}
			continue
		}
		if !ok {
			t.Errorf("%s has no MCP tool: an agent cannot drive this operation", m)
		}
	}

	// And the other direction: a tool that names a method the service layer does not have
	// is a tool that would fail at run time, whatever its tests say.
	real := map[string]bool{}
	for _, m := range methods {
		real[m] = true
	}
	for svcMethod, name := range covered {
		if !real[svcMethod] {
			t.Errorf("tool %q claims %s, which is not a method of app.Services", name, svcMethod)
		}
	}
}

// TestToolScopeMatchesServiceContract keeps the declared scope honest against the service
// interface's own documentation, which is the source of truth REST and MCP both follow.
func TestToolScopeMatchesServiceContract(t *testing.T) {
	for _, tl := range Catalog() {
		switch tl.Scope {
		case "", app.ScopeRead, app.ScopeAdmin:
		case app.ScopeRespond:
			// respond is incident response on evidence the store already holds. A tool at
			// that scope may acknowledge or close a finding, or bring behaviour back into
			// view by removing a mark; it still cannot touch permanent policy or
			// configuration, which is the line the scope draws.
			if tl.Name != "findings.set_status" && tl.Name != "findings.remove_expected" {
				t.Errorf("%s declares the respond scope; triage of a finding and removing a mark are the only tool actions it carries", tl.Name)
			}
		case app.ScopeEvidence:
			// The intake scope sits outside the authority ladder: a submitter must be able
			// to feed without learning what anyone queried. Submitting a batch is the only
			// action it carries, and it is a mutation of the store the same way the other
			// mutating tools' are.
			if tl.Name != "evidence.submit" {
				t.Errorf("%s declares the evidence scope; submitting external records is the only tool action it carries", tl.Name)
			}
		default:
			t.Errorf("%s declares unknown scope %q", tl.Name, tl.Scope)
		}
		if tl.Mutating && tl.Scope == app.ScopeRead {
			t.Errorf("%s mutates but declares only read", tl.Name)
		}
		// auth.issue_token is the one mutating tool with no declared scope: whether it is
		// allowed depends on whether any credential exists yet, which only the service can
		// answer.
		// A read tool may require admin (auth.list_tokens: credential metadata is not a
		// read for everyone). What may not happen is a mutation declared at read.
		if tl.Name != "auth.issue_token" && tl.Mutating && tl.Scope != app.ScopeAdmin && tl.Scope != app.ScopeRespond && tl.Scope != app.ScopeEvidence {
			t.Errorf("%s mutates without an admin, respond or evidence declaration", tl.Name)
		}
	}
}

// TestMutatingToolRefusalIsAudited proves the audit claim for every mutating tool: a token
// without admin is refused by the service, and the refusal is an entry in the chain that
// names the actor, the tool's action and the missing scope. Nothing here relies on the tool
// pre-checking: the transport must let the service decide so the denial exists.
func TestMutatingToolRefusalIsAudited(t *testing.T) {
	f := newFixture(t)
	for _, tl := range Catalog() {
		if !tl.Mutating || tl.Scope == "" { // issue_token's scope is decided at call time
			continue
		}
		ctx := f.toolCtx(t, "read", tl)
		_, err := tl.Call(ctx, f.svcs, minimalArgs(t, tl.Name))
		if err == nil {
			t.Errorf("%s: a read-scope token was allowed to mutate", tl.Name)
			continue
		}
		if code := app.CodeOf(err); code != app.CodeForbidden && code != app.CodeUnauthenticated {
			t.Errorf("%s: refused with %q, want forbidden or unauthenticated", tl.Name, code)
		}
		// The denial names the tool that was refused, not just the scope: the entry's route
		// is the transport's own record of which operation the caller asked for.
		page, lerr := f.svcs.Audit.ListAudit(ctx, audit.Filter{Outcome: audit.OutcomeDenied, Limit: 50})
		if lerr != nil {
			t.Fatalf("%s: audit: %v", tl.Name, lerr)
		}
		found := false
		for _, e := range page.Entries {
			if strings.HasPrefix(e.Transport, "mcp") && strings.Contains(e.Route, tl.Name) && e.Outcome == audit.OutcomeDenied {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: refusal is not in the chain with the tool named (route %q)", tl.Name, "mcp/tools/call "+tl.Name)
		}
	}
}

// TestSuccessfulMutationIsAudited is the other half: an allowed mutation is recorded with
// the transport, so a reader can tell an MCP call from a REST one.
func TestSuccessfulMutationIsAudited(t *testing.T) {
	f := newFixture(t)
	create := toolByName(t, "policies.create")
	ctx := f.toolCtx(t, "admin", create)
	res, err := create.Call(ctx, f.svcs, json.RawMessage(`{
		"name":"mcp-audited","mode":"enforce","priority":10,
		"rules":[{"pattern":"blocked.example","match":"subdomains","action":"nxdomain"}]}`))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	var pol struct {
		ID string `json:"id"`
	}
	b, _ := json.Marshal(res)
	if err := json.Unmarshal(b, &pol); err != nil || pol.ID == "" {
		t.Fatalf("create returned %s", b)
	}

	page, err := f.svcs.Audit.ListAudit(ctx, audit.Filter{Action: "policy.create", ObjectID: pol.ID, Limit: 10})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if len(page.Entries) == 0 {
		t.Fatal("an allowed policy.create left no audit entry")
	}
	entry := page.Entries[0]
	if entry.ActorID != "bootstrap" {
		t.Errorf("actor = %q, want the admin token's agent", entry.ActorID)
	}
	if !strings.HasPrefix(entry.Transport, "mcp") {
		t.Errorf("transport = %q, want mcp: the entry must name the face the call came through", entry.Transport)
	}
}

// TestEveryToolSchemaIsAnObject keeps the catalogue valid MCP: an input schema whose root is
// not an object is rejected by every client before the call is sent.
func TestEveryToolSchemaIsAnObject(t *testing.T) {
	for _, tl := range Catalog() {
		if tl.Schema["type"] != "object" {
			t.Errorf("%s: schema root type = %v, want object", tl.Name, tl.Schema["type"])
		}
		props, ok := tl.Schema["properties"].(map[string]any)
		if !ok {
			t.Errorf("%s: schema has no properties object", tl.Name)
			continue
		}
		required, _ := tl.Schema["required"].([]string)
		for _, r := range required {
			if _, ok := props[r]; !ok {
				t.Errorf("%s: required %q is not a declared property", tl.Name, r)
			}
		}
		if tl.Description == "" || tl.Title == "" {
			t.Errorf("%s: needs a title and a description for a client to show", tl.Name)
		}
	}
}

// minimalArgs is the smallest argument object that gets past argument validation, so the
// call reaches the service and the service is the thing that refuses. Each entry names a
// plausible id: the point is that scope is checked before the id is looked up, which is the
// order the service layer documents.
func minimalArgs(t *testing.T, name string) json.RawMessage {
	t.Helper()
	switch name {
	case "auth.revoke_token":
		return json.RawMessage(`{"token_id":"tok-000000"}`)
	case "feeds.delete", "feeds.sync":
		return json.RawMessage(`{"id":"1"}`)
	case "rules.revert":
		return json.RawMessage(`{"generation":1}`)
	case "policies.revert":
		return json.RawMessage(`{"policy_id":"pol-000000","version":1}`)
	case "policies.delete":
		return json.RawMessage(`{"id":"pol-000000"}`)
	case "webhooks.delete":
		return json.RawMessage(`{"id":"whk-000000"}`)
	case "webhooks.create":
		// Minimal valid args so the refusal the test is proving is the scope check, not
		// argument decoding: argument shape is guarded by the schema test, this one is the
		// audit chain.
		return json.RawMessage(`{"url":"https://example.com/audited","event_types":["feed.stale"]}`)
	case "policies.update":
		return json.RawMessage(`{"id":"pol-000000","name":"x","mode":"enforce","rules":[{"pattern":"a.example","match":"exact","action":"nxdomain"}]}`)
	case "policies.create":
		return json.RawMessage(`{"name":"x","mode":"enforce","rules":[{"pattern":"a.example","match":"exact","action":"nxdomain"}]}`)
	case "findings.mark_expected":
		return json.RawMessage(`{"id":"fnd-000000","note":"known"}`)
	case "findings.remove_expected":
		return json.RawMessage(`{"id":"exp-000000"}`)
	case "findings.set_status":
		return json.RawMessage(`{"id":"fnd-000000","status":"acknowledged"}`)
	default:
		return json.RawMessage(`{}`)
	}
}

func toolByName(t *testing.T, name string) *tool {
	t.Helper()
	for _, tl := range Catalog() {
		if tl.Name == name {
			return tl
		}
	}
	t.Fatalf("no tool %q", name)
	return nil
}

// TestToolsReachTheirCoveredMethods proves each coveredByTool entry by calling the tool: an
// exemption the rule cannot demonstrate is the omission the 1:1 test exists to catch.
//
//   - policies.create with a ttl reaches Policies.CreateTemporary (the policy comes back with
//     an expiry, which only that method sets), and without one reaches Policies.CreatePolicy.
//   - policies.preview with delete_policy_id reaches PreviewDelete and with revert_generation
//     reaches PreviewRevert; both answer {"diff": …}, the same body REST gives.
func TestToolsReachTheirCoveredMethods(t *testing.T) {
	f := newFixture(t)
	create := toolByName(t, "policies.create")
	cctx := f.toolCtx(t, "admin", create)

	// Permanent: no expiry.
	perm, err := create.Call(cctx, f.svcs, json.RawMessage(`{
		"name":"perm-cover","mode":"enforce",
		"rules":[{"pattern":"perm.example","match":"exact","action":"nxdomain"}]}`))
	if err != nil {
		t.Fatalf("permanent create: %v", err)
	}
	// expires_at is a time.Time, so omitempty does not drop it: the permanent case is the
	// zero time rather than an absent field.
	if exp := jsonField(t, perm, "expires_at"); exp != "" && exp != "0001-01-01T00:00:00Z" {
		t.Errorf("a permanent policy came back with expires %q", exp)
	}

	// Temporary: the same tool, a ttl, and the service must have gone through
	// Policies.CreateTemporary (only it stamps expires_at and incident).
	temp, err := create.Call(cctx, f.svcs, json.RawMessage(`{
		"name":"temp-cover","mode":"enforce","ttl":"30m","incident_id":"inc-1",
		"rules":[{"pattern":"temp.example","match":"exact","action":"nxdomain"}]}`))
	if err != nil {
		t.Fatalf("temporary create: %v", err)
	}
	if exp := jsonField(t, temp, "expires_at"); exp == "" || exp == "0001-01-01T00:00:00Z" {
		t.Errorf("a temporary policy came back without an expiry: %#v", temp)
	}

	// incident_id without a ttl is refused, the way REST refuses it.
	if _, err := create.Call(cctx, f.svcs, json.RawMessage(`{
		"name":"incident-no-ttl","mode":"enforce","incident_id":"inc-2",
		"rules":[{"pattern":"x.example","match":"exact","action":"nxdomain"}]}`)); err == nil {
		t.Error("incident_id without a ttl was accepted")
	} else if code := app.CodeOf(err); code != app.CodeInvalidArgument {
		t.Errorf("incident_id without a ttl refused with %q, want invalid_argument", code)
	}

	// The two dry runs, read scope, answering {"diff": …}.
	preview := toolByName(t, "policies.preview")
	pctx := f.toolCtx(t, "read", preview)
	permID := jsonField(t, perm, "id")
	if permID == "" {
		t.Fatalf("permanent create returned no id: %#v", perm)
	}
	for _, args := range []string{
		`{"delete_policy_id":"` + permID + `"}`,
		`{"revert_generation":1}`,
	} {
		out, err := preview.Call(pctx, f.svcs, json.RawMessage(args))
		if err != nil {
			t.Fatalf("preview %s: %v", args, err)
		}
		raw, _ := json.Marshal(out)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("preview %s returned %s", args, raw)
		}
		if _, ok := body["diff"]; !ok {
			t.Errorf("preview %s answered %s, want a diff", args, raw)
		}
	}
}

// jsonField reads one top-level string field from a tool result, whether the tool returned a
// struct or a map.
func jsonField(t *testing.T, v any, field string) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("result is not an object: %s", raw)
	}
	s, _ := m[field].(string)
	return s
}
