package main

// D43 at the wiring level: a SIGHUP that would widen enforcement is refused in full,
// the same edit is accepted once the live generation no longer scopes the tag, and a
// narrowing edit (a new binding that pulls a source under a tag) is applied.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// reloadFixture is one assembled process: the config file the reload re-reads, the
// engine whose live generation the D43 check reads, and the log the refusal writes to.
type reloadFixture struct {
	path    string
	rt      *runtime
	engine  *dns.Engine
	rtr     *router
	servers []*dns.Server
	gate    *reloadGate
	logger  *slog.Logger
	log     *bytes.Buffer
}

// newReloadFixture assembles a process over a temp directory and publishes one
// generation whose rules are scoped to the given tags.
func newReloadFixture(t *testing.T, clients []config.ClientBinding, scopedTags []string, rules ...policy.Rule) *reloadFixture {
	t.Helper()
	return newReloadFixtureRoutes(t, clients, nil, scopedTags, rules...)
}

// newReloadFixtureRoutes assembles a process whose config carries an explicit route
// table; nil means the single unscoped default route.
func newReloadFixtureRoutes(t *testing.T, clients []config.ClientBinding, routes []config.Route, scopedTags []string, rules ...policy.Rule) *reloadFixture {
	t.Helper()
	dir := t.TempDir()
	snapshotDir := filepath.Join(dir, "snap")
	if err := os.Mkdir(snapshotDir, 0o755); err != nil {
		t.Fatalf("mkdir snapshots: %v", err)
	}

	path := filepath.Join(dir, "config.json")
	if routes == nil {
		writeReloadConfig(t, path, snapshotDir, clients)
	} else {
		writeReloadConfigRoutes(t, path, snapshotDir, clients, routes)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))

	engine, rtr, servers, err := assemble(cfg, logger, nil)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	t.Cleanup(func() { _ = rtr.Close() })

	writeGeneration(t, snapshotDir, 1, scopedTags, rules...)
	if _, err := engine.Reload(context.Background()); err != nil {
		t.Fatalf("publish generation 1: %v", err)
	}

	return &reloadFixture{
		path: path, rt: &runtime{path: path, cfg: cfg},
		engine: engine, rtr: rtr, servers: servers, gate: &reloadGate{},
		logger: logger, log: &log,
	}
}

// reload re-reads the config file the way SIGHUP does.
func (f *reloadFixture) reload(t *testing.T) {
	t.Helper()
	reloadConfig(f.rt, f.engine, f.rtr, f.servers, &tickbox{}, f.gate, f.logger)
}

// verdict reports the engine's decision for source about scoped.test.
func (f *reloadFixture) verdict(t *testing.T, source string) policy.Action {
	t.Helper()
	res, err := f.engine.Evaluate(context.Background(), dns.Question{
		Name: "scoped.test", QType: 1, QClass: 1, ClientIP: netip.MustParseAddr(source),
	})
	if err != nil {
		t.Fatalf("Engine.Evaluate: %v", err)
	}
	return res.Action
}

// bindings reports how many clients[] entries the runtime believes are in force.
func (f *reloadFixture) bindings() int { return len(f.rt.current().Clients) }

// writeReloadConfig writes a config whose clients[] are the given {id,tag,prefix}
// triples.
func writeReloadConfig(t *testing.T, path, snapshotDir string, clients []config.ClientBinding) {
	t.Helper()
	writeReloadConfigRoutes(t, path, snapshotDir, clients,
		[]config.Route{{ID: "default", Upstreams: []string{"stub"}}})
}

// writeReloadConfigRoutes writes the same config with an explicit route table, which is
// what a route-scoped test needs.
func writeReloadConfigRoutes(t *testing.T, path, snapshotDir string, clients []config.ClientBinding, routes []config.Route) {
	t.Helper()
	type binding struct {
		ID       string   `json:"id"`
		Tag      string   `json:"tag"`
		Prefixes []string `json:"prefixes"`
	}
	bs := make([]binding, 0, len(clients))
	for _, c := range clients {
		bs = append(bs, binding{c.ID, c.Tag, c.Prefixes})
	}
	routeDocs := make([]map[string]any, 0, len(routes))
	for _, r := range routes {
		doc := map[string]any{"id": r.ID, "upstreams": r.Upstreams}
		if len(r.Clients) > 0 {
			doc["clients"] = r.Clients
		}
		if len(r.Zones) > 0 {
			doc["zones"] = r.Zones
		}
		if len(r.QTypes) > 0 {
			doc["qtypes"] = r.QTypes
		}
		routeDocs = append(routeDocs, doc)
	}
	doc := map[string]any{
		"snapshot": map[string]any{
			"dir": snapshotDir, "poll_interval": "200ms", "max_candidates": 8, "max_bytes": 1 << 20,
		},
		"listeners": []map[string]any{{
			"name": "dns-udp", "address": "127.0.0.1:15561", "protocol": "udp",
			"udp_size": 4096, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 128,
		}},
		"upstreams": []map[string]any{{
			"name": "stub", "address": "127.0.0.1:5399", "transport": "udp",
			"pool_size": 2, "timeout": "2s", "weight": 1, "enabled": true,
		}},
		"routes":  routeDocs,
		"clients": bs,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

// writeGeneration compiles one generation against a tag universe and writes it in the
// loader's envelope, the way the management plane publishes.
func writeGeneration(t *testing.T, dir string, gen uint64, tags []string, rules ...policy.Rule) {
	t.Helper()
	set, err := policy.Compile(policy.CompileSpec{
		Generation: gen, Compiler: "0.1.0", CompiledAt: time.Unix(0, 0).UTC(),
		Rules: rules, Tags: tags,
	})
	if err != nil {
		t.Fatalf("compile generation %d with tags %v: %v", gen, tags, err)
	}
	env := policy.SnapshotFile{FormatVersion: 2, Compiler: "0.1.0", WrittenAt: time.Unix(0, 0).UTC(), Set: *set}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("snapshot-%020d.json", gen))
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("write snapshot: %v", err)
	}
}

// scopedRule is one NXDOMAIN subdomain rule, scoped to tags when they are given.
func scopedRule(id, pattern string, tags ...string) policy.Rule {
	return policy.Rule{
		ID: id, Pattern: pattern, Match: policy.MatchSubdomains,
		Action: policy.ActionNXDomain, Source: policy.SourceManual, Clients: tags,
	}
}

// TestReloadRefusesABindingDeletion is D43's case under D46's coverage rule: the tag
// stops existing, so every address it covered loses the rules the live generation scopes
// to it. The reload is refused in full — old config, old identity, old generation — and
// the message names the tag, the addresses and both remedies.
func TestReloadRefusesABindingDeletion(t *testing.T) {
	f := newReloadFixture(t,
		[]config.ClientBinding{
			{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
			{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
		},
		[]string{"staff", "guest"},
		scopedRule("block-staff", "scoped.test", "staff"),
	)
	before := f.verdict(t, "127.0.0.2")
	if before != policy.ActionNXDomain {
		t.Fatalf("baseline verdict for the staff source = %s, want nxdomain", before)
	}

	// The edit: delete the staff binding. config.Validate accepts this — removing a
	// binding is always legal.
	writeReloadConfig(t, f.path, f.rt.current().Snapshot.Dir, []config.ClientBinding{
		{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
	})
	f.reload(t)

	out := f.log.String()
	for _, want := range []string{"config reload refused", "staff", "restore the binding",
		"publish a generation that no longer scopes"} {
		if !strings.Contains(out, want) {
			t.Errorf("refusal log does not name %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "client identity applied") {
		t.Errorf("identity was applied despite the refusal:\n%s", out)
	}
	// Refused in full: nothing the file no longer holds may have been swapped in.
	if got := f.bindings(); got != 2 {
		t.Fatalf("clients in force = %d after a refused reload, want the previous 2", got)
	}
	if got := f.verdict(t, "127.0.0.2"); got != policy.ActionNXDomain {
		t.Fatalf("verdict for the staff source = %s after a refused reload, want nxdomain", got)
	}

	// The remedy: publish a generation that no longer scopes staff, and the same edit
	// is accepted — it is no longer an orphan, not a special case.
	writeGeneration(t, f.rt.current().Snapshot.Dir, 2, []string{"staff", "guest"},
		scopedRule("everyone", "scoped.test"))
	if _, err := f.engine.Reload(context.Background()); err != nil {
		t.Fatalf("publish unscoped generation 2: %v", err)
	}
	f.reload(t)
	if got := f.bindings(); got != 1 {
		t.Fatalf("clients in force = %d after the remedy, want 1", got)
	}
	if !strings.Contains(f.log.String(), "client identity applied") {
		t.Fatalf("the remedy edit was not applied:\n%s", f.log.String())
	}
}

// TestReloadRefusesATagReassignment is D46's own case: swapping the two tags' prefixes
// keeps both tags produced, so a tag-based guard accepted it — and 127.0.0.2 silently
// stopped being staff. Coverage refuses it, naming the address that changed hands.
func TestReloadRefusesATagReassignment(t *testing.T) {
	f := newReloadFixture(t,
		[]config.ClientBinding{
			{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
			{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
		},
		[]string{"staff", "guest"},
		scopedRule("block-staff", "scoped.test", "staff"),
	)
	if got := f.verdict(t, "127.0.0.2"); got != policy.ActionNXDomain {
		t.Fatalf("baseline verdict for the staff source = %s, want nxdomain", got)
	}

	writeReloadConfig(t, f.path, f.rt.current().Snapshot.Dir, []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.3"}},
		{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.2"}},
	})
	f.reload(t)

	out := f.log.String()
	for _, want := range []string{"config reload refused", "127.0.0.2/32", "tag", "staff",
		"restore the binding", "publish a generation that no longer scopes the tag to those addresses"} {
		if !strings.Contains(out, want) {
			t.Errorf("reassignment refusal does not name %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "client identity applied") {
		t.Errorf("identity was applied despite the refusal:\n%s", out)
	}
	if got := f.verdict(t, "127.0.0.2"); got != policy.ActionNXDomain {
		t.Fatalf("verdict for the staff source = %s after a refused reassignment, want nxdomain", got)
	}

	// The remedy is the same one: publish a generation that no longer scopes staff to
	// those addresses, and the identical edit applies.
	writeGeneration(t, f.rt.current().Snapshot.Dir, 2, []string{"staff", "guest"},
		scopedRule("everyone", "scoped.test"))
	if _, err := f.engine.Reload(context.Background()); err != nil {
		t.Fatalf("publish unscoped generation 2: %v", err)
	}
	f.reload(t)
	if !strings.Contains(f.log.String(), "client identity applied") {
		t.Fatalf("the remedy edit was not applied:\n%s", f.log.String())
	}
}

// TestReloadAcceptsANewTagNoRuleUses: adding a binding for a tag no live rule scopes is
// accepted — it cannot loosen anything, and it is the operator preparing a scope. Nothing
// changes for the new source until a generation scopes the tag.
func TestReloadAcceptsANewTagNoRuleUses(t *testing.T) {
	f := newReloadFixture(t,
		[]config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}}},
		[]string{"staff"},
		scopedRule("block-staff", "scoped.test", "staff"),
	)
	if got := f.verdict(t, "127.0.0.7"); got != policy.ActionAllow {
		t.Fatalf("baseline verdict for the new source = %s, want allow", got)
	}

	writeReloadConfig(t, f.path, f.rt.current().Snapshot.Dir, []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
		{ID: "v", Tag: "vip", Prefixes: []string{"127.0.0.7"}},
	})
	f.reload(t)

	out := f.log.String()
	if strings.Contains(out, "config reload refused") {
		t.Fatalf("adding a tag no rule scopes was refused:\n%s", out)
	}
	if !strings.Contains(out, `tags="[staff vip]"`) {
		t.Errorf("the new tag is not in force:\n%s", out)
	}
	// Accepted, and nothing changes for the source: no live rule scopes vip, so it is
	// answered from the unscoped index exactly as before.
	if got := f.verdict(t, "127.0.0.7"); got != policy.ActionAllow {
		t.Fatalf("verdict for the new source = %s after the binding was added, want allow", got)
	}
}

// TestReloadAppliesANarrowingEdit is the other half of the guard: a binding that pulls a
// previously unbound source under a scoped tag adds enforcement, so it is applied and the
// source starts being blocked.
func TestReloadAppliesANarrowingEdit(t *testing.T) {
	f := newReloadFixture(t,
		[]config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}}},
		[]string{"staff"},
		scopedRule("block-staff", "scoped.test", "staff"),
	)
	if got := f.verdict(t, "198.51.100.7"); got != policy.ActionAllow {
		t.Fatalf("baseline verdict for an unbound source = %s, want allow", got)
	}

	writeReloadConfig(t, f.path, f.rt.current().Snapshot.Dir, []config.ClientBinding{
		{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
		{ID: "c", Tag: "staff", Prefixes: []string{"198.51.100.0/24"}},
	})
	f.reload(t)

	if got := f.verdict(t, "198.51.100.7"); got != policy.ActionNXDomain {
		t.Fatalf("verdict for the newly bound source = %s, want nxdomain", got)
	}
	if !strings.Contains(f.log.String(), "client identity applied") {
		t.Fatalf("narrowing edit was not applied:\n%s", f.log.String())
	}
}

// TestStartupStatesTheGuardIsReloadScoped is D48: the process says, once, that identity
// came from its own file and that the coverage guard is a reload-time comparison, and it
// prints the counts that make a restart which loses a binding visible.
func TestStartupStatesTheGuardIsReloadScoped(t *testing.T) {
	f := newReloadFixture(t,
		[]config.ClientBinding{
			{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
			{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
		},
		[]string{"staff", "guest"},
		scopedRule("block-staff", "scoped.test", "staff"),
	)

	var buf bytes.Buffer
	logClientIdentity(slog.New(slog.NewTextHandler(&buf, nil)), f.rt.current(), f.engine, currentStatus(t, f.engine))
	out := buf.String()

	for _, want := range []string{
		"derived from this config file",
		"reloads only",
		"no previous identity to compare",
		"client_bindings=2",
		"client_tags=2",
		// logfmt quotes a value containing '='; the count is the part that matters.
		`client_scopes="staff=1"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("startup identity line does not say %q:\n%s", want, out)
		}
	}
}

// TestStartupScopeCountsReportNoneWhenNothingIsScoped: the summary has to be readable
// when there is no scoped tag at all, rather than printing an empty field.
func TestStartupScopeCountsReportNoneWhenNothingIsScoped(t *testing.T) {
	f := newReloadFixture(t,
		[]config.ClientBinding{{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}}},
		[]string{"staff"},
		scopedRule("everyone", "scoped.test"),
	)
	var buf bytes.Buffer
	logClientIdentity(slog.New(slog.NewTextHandler(&buf, nil)), f.rt.current(), f.engine, currentStatus(t, f.engine))
	if !strings.Contains(buf.String(), "client_scopes=none") {
		t.Fatalf("unscoped generation did not report client_scopes=none:\n%s", buf.String())
	}
}

// currentStatus is the engine's status at the moment of the call, for the start-up line.
func currentStatus(t *testing.T, engine *dns.Engine) dns.EngineStatus {
	t.Helper()
	st, err := engine.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return st
}

// TestReloadRefusesARouteScopedTagOrphaned is D46 extended to routing: the live
// generation scopes no rules, and the only thing that makes `staff` matter is its route.
// Swapping the two tags' prefixes keeps both tags produced — so config validation is
// satisfied — and without the route half of the guard the staff host would silently move
// to the unscoped route. Deleting the binding outright is a different refusal: the route
// would name a tag nothing produces, which config.Validate refuses first.
func TestReloadRefusesARouteScopedTagOrphaned(t *testing.T) {
	routes := []config.Route{
		{ID: "staff-route", Clients: []string{"staff"}, Upstreams: []string{"stub"}},
		{ID: "default", Upstreams: []string{"stub"}},
	}
	f := newReloadFixtureRoutes(t,
		[]config.ClientBinding{
			{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.2"}},
			{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}},
		},
		routes,
		[]string{"staff", "guest"},
		// an unscoped rule: staff is protected by the route, not by a rule
		policy.Rule{ID: "block-all", Pattern: "scoped.test", Match: policy.MatchSubdomains,
			Action: policy.ActionNXDomain, Source: policy.SourceManual},
	)

	// Reassignment: both tags still produced, so validation passes and only coverage sees it.
	writeReloadConfigRoutes(t, f.path, f.rt.current().Snapshot.Dir,
		[]config.ClientBinding{
			{ID: "a", Tag: "staff", Prefixes: []string{"127.0.0.3"}},
			{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.2"}},
		}, routes)
	f.reload(t)

	out := f.log.String()
	for _, want := range []string{"config reload refused", "127.0.0.2/32", "tag", "staff",
		"restore the binding", "publish a generation that no longer scopes"} {
		if !strings.Contains(out, want) {
			t.Errorf("route-scoped refusal does not name %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "client identity applied") {
		t.Errorf("identity was applied despite the refusal:\n%s", out)
	}
	if got := f.bindings(); got != 2 {
		t.Fatalf("clients in force = %d after a refused route-scope edit, want the previous 2", got)
	}

	// The deletion case is refused earlier and by name: the route itself would be scoped
	// to a tag no binding produces, which config.Validate refuses before the guard runs.
	writeReloadConfigRoutes(t, f.path, f.rt.current().Snapshot.Dir,
		[]config.ClientBinding{{ID: "b", Tag: "guest", Prefixes: []string{"127.0.0.3"}}}, routes)
	f.reload(t)
	if !strings.Contains(f.log.String(), "no clients[] binding produces this tag") {
		t.Fatalf("deleting a route-scoped tag's binding was not refused by name:\n%s", f.log.String())
	}
	if got := f.bindings(); got != 2 {
		t.Fatalf("clients in force = %d after the refused deletion, want 2", got)
	}
}
