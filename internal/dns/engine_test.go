package dns

import (
	"context"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

func newTestEngine(t *testing.T, dir string) (*Engine, *Loader) {
	t.Helper()
	loader := newTestLoader(t, dir)
	eng, err := NewEngine("node-test", loader)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return eng, loader
}

// TestEngineStatusCarriesInstance covers review 008 N1: InstanceID is populated by
// the wiring, not left empty for every status render.
func TestEngineStatusCarriesInstance(t *testing.T) {
	eng, _ := newTestEngine(t, t.TempDir())
	st, err := eng.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.InstanceID != "node-test" {
		t.Fatalf("InstanceID = %q, want node-test", st.InstanceID)
	}
	if st.Published || st.Ready {
		t.Fatalf("status before any load = published:%v ready:%v, want false/false", st.Published, st.Ready)
	}
	if st.Uptime <= 0 {
		t.Fatal("uptime not reported")
	}
}

// TestEngineEvaluateUsesTheSameDecisionPath: a blocked name is reported with the
// rule and generation, an allowed one as allow, and nothing contacts an upstream
// (the engine holds no exchanger at all).
func TestEngineEvaluateUsesTheSameDecisionPath(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 3, []policy.Rule{blockedRule("r-1", "blocked.test")})
	eng, loader := newTestEngine(t, dir)
	loader.PollOnce(context.Background())

	got, err := eng.Evaluate(context.Background(), Question{Name: "a.blocked.test", QType: 1, QClass: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got.Action != policy.ActionNXDomain || got.RuleID != "r-1" || got.Generation != 3 {
		t.Fatalf("evaluate = %+v, want nxdomain/r-1/gen 3", got)
	}
	if got.Rcode != 3 { // NXDOMAIN
		t.Fatalf("rcode = %d, want 3", got.Rcode)
	}
	if len(got.Answers) != 0 {
		t.Fatalf("evaluate returned %d answers; it must never contact an upstream", len(got.Answers))
	}

	allowed, err := eng.Evaluate(context.Background(), Question{Name: "other.test", QType: 1, QClass: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if allowed.Action != policy.ActionAllow || allowed.RuleID != "" {
		t.Fatalf("allowed = %+v, want allow with no rule", allowed)
	}
}

// TestEngineUppercaseNameIsNormalised: the engine is a boundary, so it normalises
// rather than requiring callers to know MatchInput's precondition.
func TestEngineUppercaseNameIsNormalised(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	eng, loader := newTestEngine(t, dir)
	loader.PollOnce(context.Background())

	got, err := eng.Evaluate(context.Background(), Question{Name: "A.Blocked.TEST."})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got.Action != policy.ActionNXDomain {
		t.Fatalf("mixed-case name decided %s, want nxdomain", got.Action)
	}
}

// TestEngineReloadAdvancesGeneration drives the poll through the engine handle.
func TestEngineReloadAdvancesGeneration(t *testing.T) {
	dir := t.TempDir()
	eng, _ := newTestEngine(t, dir)

	if gen, err := eng.Reload(context.Background()); err != nil || gen != 0 {
		t.Fatalf("first reload = %d, %v; want 0 (cold start)", gen, err)
	}
	writeSnapshot(t, dir, 7, []policy.Rule{blockedRule("r-7", "new.test")})
	gen, err := eng.Reload(context.Background())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if gen != 7 {
		t.Fatalf("generation = %d, want 7", gen)
	}
}

// TestEngineVerifyProbesTheLiveTable is ADR-0008's mechanism: the pattern is pushed
// through the same evaluator and the observed action is compared with the expected one.
func TestEngineVerifyProbesTheLiveTable(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 5, []policy.Rule{blockedRule("r-1", "blocked.test")})
	eng, loader := newTestEngine(t, dir)
	loader.PollOnce(context.Background())

	ok, err := eng.Verify(context.Background(), []string{"blocked.test"}, policy.ActionNXDomain)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(ok) != 1 || !ok[0].OK || ok[0].Observed != policy.ActionNXDomain {
		t.Fatalf("verify = %+v, want one OK nxdomain observation", ok)
	}
	if ok[0].Generation != 5 || ok[0].ProbedAt.IsZero() {
		t.Fatalf("verification lacks generation/probe time: %+v", ok[0])
	}

	bad, err := eng.Verify(context.Background(), []string{"not-blocked.test"}, policy.ActionNXDomain)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if bad[0].OK || bad[0].Observed != policy.ActionAllow || !strings.Contains(bad[0].Detail, "allow") {
		t.Fatalf("mismatch not reported honestly: %+v", bad[0])
	}
}

// TestEngineVerifyBeforePublication: there is no set to probe, and that is an error
// rather than a silent "verified".
func TestEngineVerifyBeforePublication(t *testing.T) {
	eng, _ := newTestEngine(t, t.TempDir())
	if _, err := eng.Verify(context.Background(), []string{"x.test"}, policy.ActionNXDomain); err == nil {
		t.Fatal("Verify succeeded with no published set")
	}
}

// TestEngineEvaluateHonoursContext keeps cancellation from being swallowed.
func TestEngineEvaluateHonoursContext(t *testing.T) {
	eng, _ := newTestEngine(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := eng.Evaluate(ctx, Question{Name: "a.test"}); err == nil {
		t.Fatal("cancelled context was ignored")
	}
	if _, err := eng.Reload(ctx); err == nil {
		t.Fatal("cancelled context was ignored by Reload")
	}
}

// TestEngineReloadReportsRefusedPublish is review 016 B1. A corrupt candidate must
// leave the serving generation alone AND return a non-nil error: the reload loop reads
// the error as "the publish was refused", and swallowing it reports success for a
// publish that never happened.
func TestEngineReloadReportsRefusedPublish(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	eng, _ := newTestEngine(t, dir)

	gen, err := eng.Reload(context.Background())
	if err != nil {
		t.Fatalf("first reload: %v", err)
	}
	if gen != 1 {
		t.Fatalf("generation = %d, want 1", gen)
	}

	// A newer generation that cannot be parsed.
	writeRaw(t, dir, 2, []byte("{ not json"))

	gen, err = eng.Reload(context.Background())
	if err == nil {
		t.Fatal("reload of a corrupt candidate returned no error: a refused publish reported success")
	}
	if gen != 1 {
		t.Fatalf("generation = %d, want the previous 1 (the publish was refused)", gen)
	}

	// The refused candidate must not disturb what is serving.
	got, err := eng.Evaluate(context.Background(), Question{Name: "a.blocked.test", QType: 1, QClass: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got.Action != policy.ActionNXDomain || got.Generation != 1 {
		t.Fatalf("after a refused publish: %+v, want the gen-1 rule still enforcing", got)
	}
}

// TestEvaluateDetailOnlyWhenNothingIsPublished is D16(b): the not-published fallback
// is self-evident in the payload, and a real verdict never sets Detail — including an
// allow from a loaded EMPTY set, which is the case the flag exists to distinguish.
func TestEvaluateDetailOnlyWhenNothingIsPublished(t *testing.T) {
	eng, loader := newTestEngine(t, t.TempDir())

	// Nothing published yet: allow on the answer path (D13) but labelled (D16(b)).
	before, err := eng.Evaluate(context.Background(), Question{Name: "a.test", QType: 1, QClass: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if before.Action != policy.ActionAllow {
		t.Fatalf("action = %s, want allow (D13 answer-path fallback)", before.Action)
	}
	if before.Detail != DetailNotPublished {
		t.Fatalf("detail = %q, want %q", before.Detail, DetailNotPublished)
	}

	// Cold start publishes an EMPTY compiled set: still an allow, but now a verdict.
	loader.PollOnce(context.Background())
	if loader.Current() == nil {
		t.Fatal("no set published after the first poll")
	}
	after, err := eng.Evaluate(context.Background(), Question{Name: "a.test", QType: 1, QClass: 1})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if after.Action != policy.ActionAllow {
		t.Fatalf("action = %s, want allow", after.Action)
	}
	if after.Detail != "" {
		t.Fatalf("detail = %q, want empty: an allow from a loaded set is a real verdict", after.Detail)
	}
}

// TestEngineInstanceIDIsPerEngine is D16(c): identity belongs to the Engine, not to a
// construction-time write into the loader, so two engines over one loader do not
// overwrite each other.
func TestEngineInstanceIDIsPerEngine(t *testing.T) {
	dir := t.TempDir()
	writeSnapshot(t, dir, 1, []policy.Rule{blockedRule("r-1", "blocked.test")})
	loader := newTestLoader(t, dir)
	loader.PollOnce(context.Background())

	first, err := NewEngine("node-a", loader)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	second, err := NewEngine("node-b", loader)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	a, err := first.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	b, err := second.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if a.InstanceID != "node-a" || b.InstanceID != "node-b" {
		t.Fatalf("instance ids = %q, %q; want node-a, node-b", a.InstanceID, b.InstanceID)
	}

	// The loader's own status must carry no identity at all.
	if raw := loader.Status(); raw.InstanceID != "" {
		t.Fatalf("LoaderStatus set InstanceID = %q; identity is the engine's", raw.InstanceID)
	}
}
