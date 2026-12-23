package app_test

// TestPolicy is the only thing in the platform that writes `verified_blocking`, and it writes it
// because a probe observed it. These tests hold both halves: the probe's evidence reaches the
// status (Observed, and therefore the response body), and a probe that did not observe the block
// never claims one.

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
	"github.com/nextgridit-team/aegis-dns/internal/verify"
)

// probeEngine is a live rule table that answers what the test decides, so the service's wiring is
// under test rather than the evaluator (which internal/dns proves on its own).
type probeEngine struct {
	verifications []dns.Verification
	byPattern     map[string]dns.Verification
	err           error
	seen          []string
}

func (p *probeEngine) Current() *policy.CompiledSet { return nil }
func (p *probeEngine) Ready() bool                  { return true }
func (p *probeEngine) LoadErrors() uint64           { return 0 }
func (p *probeEngine) PollOnce(ctx context.Context) dns.PollResult {
	return dns.PollResult{}
}
func (p *probeEngine) Status() dns.EngineStatus { return dns.EngineStatus{} }
func (p *probeEngine) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error) {
	p.seen = append(p.seen, patterns...)
	if p.err != nil {
		return nil, p.err
	}
	if p.byPattern != nil {
		out := make([]dns.Verification, 0, len(patterns))
		for _, want := range patterns {
			out = append(out, p.byPattern[want])
		}
		return out, nil
	}
	return p.verifications, nil
}

func probeHarness(t *testing.T, engine app.EngineView) (*app.Services, *storage.Store, app.Principal, app.Principal) {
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
	svcs, err := app.New(app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Engine: engine,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	adminTok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, adminTok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	readTok, err := svcs.Auth.IssueToken(probeCtx(ctx, admin), app.TokenRequest{AgentID: "prober", Scopes: []app.Scope{app.ScopeRead}})
	if err != nil {
		t.Fatalf("issue read: %v", err)
	}
	read, err := svcs.Auth.Authenticate(ctx, readTok.Secret)
	if err != nil {
		t.Fatalf("authenticate read: %v", err)
	}
	return svcs, store, admin, read
}

func probeCtx(ctx context.Context, p app.Principal) context.Context {
	return app.WithPrincipal(app.WithTransport(ctx, "test"), p)
}

func TestTestPolicyReportsWhatTheProbeObserved(t *testing.T) {
	engine := &probeEngine{verifications: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Rcode: 3, Generation: 9, OK: true, ProbedAt: time.Now().UTC(),
	}}}
	svcs, _, admin, read := probeHarness(t, engine)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "probe", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State != policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %q after a successful probe, want verified_blocking", status.State)
	}
	if status.Observed == nil || status.Observed.Rcode != 3 {
		t.Fatalf("observed = %+v, want the probe's rcode 3", status.Observed)
	}
	if status.Generation != 9 {
		t.Fatalf("generation = %d, want the probed generation 9", status.Generation)
	}
	if status.VerifiedAt.IsZero() {
		t.Fatal("verified_at is zero: the status does not say when it was observed")
	}
	if len(engine.seen) != 1 || engine.seen[0] != "ads.example.com" {
		t.Fatalf("probed patterns = %v, want the policy's own rule", engine.seen)
	}
	// The write is durable, not just a response.
	row, err := svcs.Policies.GetPolicy(probeCtx(context.Background(), read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.Enforcement.State != policy.EnforcementVerifiedBlocking {
		t.Fatalf("stored enforcement = %q, want verified_blocking", row.Enforcement.State)
	}
}

// TestFailedProbeNeverClaimsABlock: a rule that did not observe the block must not be reported as
// verified, and the detail must say what was seen instead.
func TestFailedProbeNeverClaimsABlock(t *testing.T) {
	engine := &probeEngine{verifications: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionAllow,
		Rcode: 0, OK: false, Detail: `engine returned allow (rule "")`, ProbedAt: time.Now().UTC(),
	}}}
	svcs, _, admin, read := probeHarness(t, engine)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "probe-bad", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State != policy.EnforcementFailed {
		t.Fatalf("state = %q after a probe that saw no block, want failed", status.State)
	}
	if !strings.Contains(status.Detail, "allow") {
		t.Fatalf("detail = %q, want the observed action", status.Detail)
	}
}

// TestNoLiveRuleTableClaimsNothing: a process with no compiled set cannot verify anything, so it
// returns the stored status and invents no observation.
func TestNoLiveRuleTableClaimsNothing(t *testing.T) {
	svcs, _, admin, read := probeHarness(t, nil)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "probe-none", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State == policy.EnforcementVerifiedBlocking {
		t.Fatal("a process with no rule table reported verified_blocking")
	}
	if status.Observed != nil {
		t.Fatalf("observed = %+v with no probe run", status.Observed)
	}
}

// TestAllowPolicyProbeNeverClaimsVerifiedBlocking is the state rule: a policy whose rule action is
// `allow`, probed against itself, observes `allow` — and used to be stamped verified_blocking
// because every probe succeeded. The state is a claim about blocking, so an observation of allow
// must leave the policy's previous enforcement state alone.
func TestAllowPolicyProbeNeverClaimsVerifiedBlocking(t *testing.T) {
	engine := &probeEngine{verifications: []dns.Verification{{
		Pattern: "allowed.example.com", Expected: policy.ActionAllow, Observed: policy.ActionAllow,
		Rcode: 0, Generation: 4, OK: true, ProbedAt: time.Now().UTC(),
	}}}
	svcs, _, admin, read := probeHarness(t, engine)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "allow-probe", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "allowed.example.com", Match: policy.MatchExact, Action: policy.ActionAllow}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	before := created.Enforcement.State

	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State == policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %q after a probe observed %s: verified_blocking claims a block that did not happen",
			status.State, policy.ActionAllow)
	}
	if status.State != before {
		t.Fatalf("state = %q after an unblocking probe, want the previous state %q untouched", status.State, before)
	}
	if status.Observed == nil || status.Observed.Rcode != 0 {
		t.Fatalf("observed = %+v, want the probe's rcode 0 reported", status.Observed)
	}
	row, err := svcs.Policies.GetPolicy(probeCtx(context.Background(), read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.Enforcement.State == policy.EnforcementVerifiedBlocking {
		t.Fatalf("stored enforcement = %q: an unblocking probe wrote a blocking claim to the database",
			row.Enforcement.State)
	}
}

// TestNoDataProbeClaimsVerifiedBlocking is the other half of F3: NODATA shares rcode NOERROR with
// allow, so the decision must read the observed action rather than the rcode alone. A suppressed
// answer is a block and earns the state.
func TestNoDataProbeClaimsVerifiedBlocking(t *testing.T) {
	engine := &probeEngine{verifications: []dns.Verification{{
		Pattern: "nodata.example.com", Expected: policy.ActionNoData, Observed: policy.ActionNoData,
		Rcode: 0, Generation: 5, OK: true, ProbedAt: time.Now().UTC(),
	}}}
	svcs, _, admin, read := probeHarness(t, engine)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "nodata-probe", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "nodata.example.com", Match: policy.MatchExact, Action: policy.ActionNoData}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State != policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %q after the probe observed %s, want verified_blocking: rcode 0 must not decide alone",
			status.State, policy.ActionNoData)
	}
}

// TestVerifiedBlockingHasOneWriter is the "exactly one writer" rule held structurally: outside
// the rule model that defines it, the verified_blocking state is NAMED in exactly one function,
// and that function is TestPolicy. A second mention — a create path that pre-declares success, an
// approve path that trusts the rule without probing — fails here without a behavioural test having
// to notice it, which is what "exactly one writer" has to mean to be enforceable.
//
// The scan is by name rather than by call site on purpose: TestPolicy computes the state and hands
// it to SetEnforcement as a variable, so a call-site match would miss the very code it protects.
func TestVerifiedBlockingHasOneWriter(t *testing.T) {
	root := moduleRoot(t)
	// The rule model defines the state and renders it; naming it there is not a write of it.
	const exempt = "internal/policy"
	named := map[string][]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if info.IsDir() {
			if strings.HasPrefix(info.Name(), ".") || info.Name() == "testdata" ||
				strings.HasPrefix(rel, exempt) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if ok && sel.Sel.Name == "EnforcementVerifiedBlocking" {
					named[fn.Name.Name] = append(named[fn.Name.Name], rel)
				}
				if id, ok := n.(*ast.Ident); ok && id.Name == "EnforcementVerifiedBlocking" {
					named[fn.Name.Name] = append(named[fn.Name.Name], rel)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(named) != 1 {
		t.Fatalf("verified_blocking is written from %v, want exactly one function (TestPolicy)", named)
	}
	for name, sites := range named {
		if name != "TestPolicy" {
			t.Fatalf("verified_blocking's one writer is %q (%v), want TestPolicy", name, sites)
		}
	}
}

// moduleRoot walks up from this file to the module root, so the scan is anchored to the tree the
// test is compiled from rather than to the working directory.
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

// probeTable is a Prober and nothing else: the shape the management plane has in the shipped
// topology, where the live rule table belongs to another process and this one can only ask.
type probeTable struct {
	verifications []dns.Verification
	err           error
}

func (p *probeTable) Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.verifications, nil
}

// probeHarnessTable wires a Prober with no EngineView, which is aegisd's arrangement: readiness
// and generation come from the database and from health checks, and the probe goes over the wire.
func probeHarnessTable(t *testing.T, table app.Prober) (*app.Services, *storage.Store, app.Principal, app.Principal) {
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
	svcs, err := app.New(app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Prober: table,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	adminTok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, adminTok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	readTok, err := svcs.Auth.IssueToken(probeCtx(ctx, admin), app.TokenRequest{AgentID: "prober", Scopes: []app.Scope{app.ScopeRead}})
	if err != nil {
		t.Fatalf("issue read: %v", err)
	}
	read, err := svcs.Auth.Authenticate(ctx, readTok.Secret)
	if err != nil {
		t.Fatalf("authenticate read: %v", err)
	}
	return svcs, store, admin, read
}

// TestProberAloneStampsVerifiedBlocking: the management plane needs no in-process engine. A prober
// that answers is enough to write the state, which is the whole point of carrying the question over
// a socket — the observation came from the resolver, and TestPolicy is still its only writer.
func TestProberAloneStampsVerifiedBlocking(t *testing.T) {
	table := &probeTable{verifications: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Rcode: 3, Generation: 21, OK: true, ProbedAt: time.Now().UTC(),
	}}}
	svcs, _, admin, read := probeHarnessTable(t, table)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "probe-remote", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State != policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %q with a prober and no engine, want verified_blocking", status.State)
	}
	if status.Observed == nil || status.Observed.Rcode != 3 || status.Generation != 21 {
		t.Fatalf("observed = %+v generation %d, want the resolver's rcode 3 at generation 21",
			status.Observed, status.Generation)
	}
}

// TestUnreachableProberReportsFailureAndWritesNothing is the negative the channel exists for. With
// no resolver to ask, the answer names the engine it could not reach and the enforcement columns
// keep the intent the row already held: no verified_blocking, and no "failed" written into a row
// that would still read failed after the resolver came back.
func TestUnreachableProberReportsFailureAndWritesNothing(t *testing.T) {
	table := &probeTable{err: errors.New(`verify: no answer from the resolver's rule table at ` +
		`/run/aegis/verify.sock: connection refused`)}
	svcs, _, admin, read := probeHarnessTable(t, table)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "probe-unreachable", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	before := created.Enforcement.State
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy returned an error for a probe that could not run: %v", err)
	}
	if status.State != policy.EnforcementFailed {
		t.Fatalf("state = %q with no reachable engine, want failed", status.State)
	}
	if !strings.Contains(status.Detail, "/run/aegis/verify.sock") {
		t.Fatalf("detail = %q, want it to name the unreachable engine's socket", status.Detail)
	}
	if status.Observed != nil {
		t.Fatalf("observed = %+v with no probe run: unavailability is not an observation", status.Observed)
	}
	row, err := svcs.Policies.GetPolicy(probeCtx(context.Background(), read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.Enforcement.State != before {
		t.Fatalf("stored enforcement = %q, want the stored %q untouched: a probe that did not run writes nothing",
			row.Enforcement.State, before)
	}
	if row.Enforcement.Detail != "" {
		t.Fatalf("stored detail = %q, want empty: the failure belongs to this response and the audit chain", row.Enforcement.Detail)
	}
}

// TestAForgedAnswerStampsNothing runs a forged answer end to end: a peer that holds the probe socket
// answers with this request's id and a generation this process never issued. Nothing about the row
// may change - not the state, and above all not the generation, because a generation is a fact only
// the resolver can report and a number invented on the far side of a socket is not one.
func TestAForgedAnswerStampsNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	sock, err := unixgram.Listen("verify.sock")
	if err != nil {
		t.Fatalf("bind the forged resolver: %v", err)
	}
	t.Cleanup(func() { _ = sock.Close() })
	go func() {
		buf := make([]byte, verify.MaxRecord+1)
		n, from, err := sock.ReadFromUnix(buf)
		if err != nil {
			return
		}
		req := verify.Request{}
		if err := json.Unmarshal(buf[:n], &req); err != nil {
			return
		}
		// The forged answer echoes the id and the digest, so it is bound to the request it answers
		// in every way the wire can check - and still names a pattern nobody asked about. Only the
		// per-pattern binding can catch this one, which is why the id alone was never correlation.
		forged, err := json.Marshal(verify.Response{
			ID: req.ID, Digest: req.Digest,
			Probes: []verify.Probe{{
				Pattern: "some.other.name.example", Expected: "nxdomain", Observed: "nxdomain",
				OK: true, Rcode: 3, Generation: 7,
			}},
		})
		if err != nil {
			return
		}
		_, _ = sock.WriteToUnix(forged, from)
	}()
	client, err := verify.NewClient("verify.sock", 300*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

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
	svcs, err := app.New(app.Deps{
		Feeds: store, Policies: store, Audit: store, Queries: store, Tokens: store,
		System: store, Auth: auth.NewManager(store, "", now), Approvals: store,
		Webhooks:    store,
		Evidence:    store,
		ApprovalTTL: time.Hour, Now: now, CompilerVersion: "0.1.0", Prober: client,
		VerifyCounters: func() (int64, int64, int64) {
			return int64(client.Answered()), int64(client.Failed()), int64(client.Dropped())
		},
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	adminTok, err := svcs.Auth.IssueToken(ctx, app.TokenRequest{AgentID: "bootstrap", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin, err := svcs.Auth.Authenticate(ctx, adminTok.Secret)
	if err != nil {
		t.Fatalf("authenticate admin: %v", err)
	}
	readTok, err := svcs.Auth.IssueToken(probeCtx(ctx, admin), app.TokenRequest{AgentID: "prober", Scopes: []app.Scope{app.ScopeRead}})
	if err != nil {
		t.Fatalf("issue read: %v", err)
	}
	read, err := svcs.Auth.Authenticate(ctx, readTok.Secret)
	if err != nil {
		t.Fatalf("authenticate read: %v", err)
	}
	created, err := svcs.Policies.CreatePolicy(probeCtx(ctx, admin),
		policy.PolicySpec{Name: "forged", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "probe.blocked.synthetic.test.", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	status, err := svcs.Policies.TestPolicy(probeCtx(ctx, read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State == policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %q from an answer about some.other.name.example at generation 7", status.State)
	}
	if status.State != policy.EnforcementFailed {
		t.Fatalf("state = %q, want failed: a probe that got an unusable answer did not observe the rule", status.State)
	}
	if status.Observed != nil {
		t.Fatalf("observed = %+v, want none: the answer was not about this policy", status.Observed)
	}
	row, err := svcs.Policies.GetPolicy(probeCtx(ctx, read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.Enforcement.State == policy.EnforcementVerifiedBlocking {
		t.Fatal("the row was stamped verified_blocking from a forged answer")
	}
	if row.Enforcement.Generation == 7 {
		t.Fatal("the row carries generation 7, which this resolver never issued")
	}
	if client.Dropped() != 1 || client.Failed() != 0 {
		t.Fatalf("counters = dropped %d failed %d, want 1/0: the forged answer is one unusable answer",
			client.Dropped(), client.Failed())
	}
}

// TestTheStampedGenerationIsTheOneObserved is F8. The row's generation is what this process last
// wrote; the observation's generation is what the resolver reported now. Stamping the first beside
// the second dates the evidence with the bookkeeping instead of the rule table, so a row that
// already held generation 3 must move to the 12 the probe observed, not stay at 3.
func TestTheStampedGenerationIsTheOneObserved(t *testing.T) {
	engine := &probeEngine{verifications: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Rcode: 3, Generation: 3, OK: true, ProbedAt: time.Now().UTC(),
	}}}
	svcs, _, admin, read := probeHarness(t, engine)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "observed-generation", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, ""); err != nil {
		t.Fatalf("first TestPolicy: %v", err)
	}
	first, err := svcs.Policies.GetPolicy(probeCtx(context.Background(), read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if first.Enforcement.Generation != 3 {
		t.Fatalf("row generation after the first probe = %d, want the observed 3", first.Enforcement.Generation)
	}

	engine.verifications[0].Generation = 12
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("second TestPolicy: %v", err)
	}
	if status.Generation != 12 {
		t.Fatalf("status generation = %d, want the observed 12", status.Generation)
	}
	second, err := svcs.Policies.GetPolicy(probeCtx(context.Background(), read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if second.Enforcement.Generation != 12 {
		t.Fatalf("row generation = %d after a probe observed 12: the row named its own previous "+
			"generation, which is the management plane's bookkeeping rather than the observation",
			second.Enforcement.Generation)
	}
}

// TestAProbeThatSeesTwoGenerationsStampsNothing: a multi-rule policy is probed rule by rule. If the
// rule table moves between them, no single state was observed, and reporting either half would
// claim a verification that only ever half existed.
func TestAProbeThatSeesTwoGenerationsStampsNothing(t *testing.T) {
	engine := &probeEngine{verifications: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Rcode: 3, Generation: 3, OK: true, ProbedAt: time.Now().UTC(),
	}}}
	// The engine answers the first rule at generation 3 and the next at 4 - a reload landed
	// between the two questions of one policy.
	engine.byPattern = map[string]dns.Verification{
		"ads.example.com": {Pattern: "ads.example.com", Expected: policy.ActionNXDomain,
			Observed: policy.ActionNXDomain, Rcode: 3, Generation: 3, OK: true, ProbedAt: time.Now().UTC()},
		"track.example.com": {Pattern: "track.example.com", Expected: policy.ActionNXDomain,
			Observed: policy.ActionNXDomain, Rcode: 3, Generation: 4, OK: true, ProbedAt: time.Now().UTC()},
	}
	svcs, _, admin, read := probeHarness(t, engine)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "two-generations", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{
				{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain},
				{Pattern: "track.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain},
			}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	before := created.Enforcement
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State == policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %q from two generations in one probe", status.State)
	}
	if !strings.Contains(status.Detail, "two generations") {
		t.Fatalf("detail = %q, want it to name the split observation", status.Detail)
	}
	row, err := svcs.Policies.GetPolicy(probeCtx(context.Background(), read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.Enforcement.State != before.State || row.Enforcement.Generation != before.Generation {
		t.Fatalf("stored enforcement = %+v, want the row's %+v untouched", row.Enforcement, before)
	}
}

// TestABlockAtGenerationZeroStampsNothing: generation 0 names no published set — it is what a probe
// reports when there is nothing to date the observation with. A blocking rcode at generation 0 is
// therefore an observation that cannot say which state it saw, and verified_blocking is a claim
// about a state at a generation. Stamping the block and the standing generation 0 would put a
// verification on the row that names no rule table at all, so nothing is written and the caller is
// told why. This is the case the branch exists for; it had no test, so deleting the branch — which
// leaves `case blocked:` — stamped verified_blocking at generation 0 and nothing noticed.
func TestABlockAtGenerationZeroStampsNothing(t *testing.T) {
	engine := &probeEngine{verifications: []dns.Verification{{
		Pattern: "ads.example.com", Expected: policy.ActionNXDomain, Observed: policy.ActionNXDomain,
		Rcode: 3, Generation: 0, OK: true, ProbedAt: time.Now().UTC(),
	}}}
	svcs, _, admin, read := probeHarness(t, engine)
	created, err := svcs.Policies.CreatePolicy(probeCtx(context.Background(), admin),
		policy.PolicySpec{Name: "blocked-without-a-generation", Mode: policy.ModeEnforce, Priority: 10,
			Rules: []policy.Rule{{Pattern: "ads.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	before := created.Enforcement
	status, err := svcs.Policies.TestPolicy(probeCtx(context.Background(), read), created.ID, "")
	if err != nil {
		t.Fatalf("TestPolicy: %v", err)
	}
	if status.State == policy.EnforcementVerifiedBlocking {
		t.Fatalf("state = %q from a block the resolver dated generation 0: a verified block has to "+
			"name a published set", status.State)
	}
	if status.State != policy.EnforcementFailed {
		t.Fatalf("state = %q, want failed: the probe ran and could not observe a state", status.State)
	}
	if !strings.Contains(status.Detail, "generation 0") {
		t.Fatalf("detail = %q, want it to name the generation that made the observation undatable", status.Detail)
	}
	row, err := svcs.Policies.GetPolicy(probeCtx(context.Background(), read), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.Enforcement.State != before.State || row.Enforcement.Generation != before.Generation {
		t.Fatalf("stored enforcement = %+v, want the row's %+v untouched: nothing was observed at a "+
			"generation, so nothing is stamped", row.Enforcement, before)
	}
}
