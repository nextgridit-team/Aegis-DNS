package ingest

// The expiry proof, made at the ANSWER rather than at a counter: a temporary policy that expires is
// served after the expiry until something republishes the snapshot. The sweep is that something,
// and these tests measure what the resolver actually returns.

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/expirysweep"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// compileRepublisher is the production shape in miniature: the sweep is handed the compile path
// and nothing else. It applies the same rule app.Republisher does, and must: a refusal is a
// publication failure, not a success. The two are kept in step by this comment and by
// TestRefusedCompileIsNotAPublication in internal/app, which drives the service-layer seam
// rather than this one.
type compileRepublisher struct {
	c   *Compiler
	err error
}

func (r *compileRepublisher) Republish(ctx context.Context) error {
	if r.err != nil {
		return r.err
	}
	return r.c.CompileAndReport(ctx)
}

// tempBlockingPolicy inserts a temporary policy the way CreateTemporary does: active, with
// expires_at set and one nxdomain rule.
func (h *compileHarness) tempBlockingPolicy(t *testing.T, id, name, pattern string, expires time.Time) {
	t.Helper()
	now := h.clock.Now()
	row := storage.PolicyRow{
		ID: id, Name: name, Mode: "enforce", Priority: 100, State: "active", Version: 1,
		RulesJSON:   `[{"pattern":"` + pattern + `","match":"exact","action":"nxdomain"}]`,
		CreatedAt:   now,
		UpdatedAt:   now,
		ExpiresAt:   &expires,
		IncidentID:  "inc-1",
		Enforcement: "accepted",
		CreatedBy:   "agent-1",
	}
	if _, err := h.store.CreatePolicy(context.Background(), row); err != nil {
		t.Fatalf("create temporary policy: %v", err)
	}
}

// ask loads the published generation the way the resolver does and answers one question.
func ask(t *testing.T, dir string) policy.Evaluation {
	t.Helper()
	loader, err := dns.NewLoader(dir, 8, 256<<20, compilerSemver)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	loader.PollOnce(context.Background())
	set := loader.Current()
	if set == nil {
		t.Fatal("no snapshot loaded")
	}
	return policy.Evaluate(set, policy.MatchInput{QName: "tmpexp.example.com", QType: 1, QClass: 1})
}

// TestExpiryReachesTheAnswerAfterOneSweepTick is the expiry finding: before the fix the sweep
// announced the expiry, stamped the marker, and the data plane kept serving the policy forever
// because nothing republished. The assertion is the resolver's answer, not an event count.
func TestExpiryReachesTheAnswerAfterOneSweepTick(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	expires := h.clock.Now().Add(10 * time.Minute)
	h.tempBlockingPolicy(t, "pol-temp", "incident block", "tmpexp.example.com", expires)

	first, err := h.compiler().Compile(ctx)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if d := ask(t, h.dir); d.Action != policy.ActionNXDomain {
		t.Fatalf("before expiry the answer is %s, want nxdomain", d.Action)
	}

	h.clock.Advance(11 * time.Minute)
	sw := &expirysweep.Sweeper{
		Store:       h.store,
		Republisher: &compileRepublisher{c: h.compiler()},
		Now:         h.clock.Now,
	}
	announced, err := sw.Tick(ctx)
	if err != nil {
		t.Fatalf("sweep tick: %v", err)
	}
	if len(announced) != 1 || announced[0] != "pol-temp" {
		t.Fatalf("announced %v, want [pol-temp]", announced)
	}

	d := ask(t, h.dir)
	if d.Action == policy.ActionNXDomain {
		t.Fatalf("past expires_at the answer is still action=nxdomain (generation %d): the expiry was announced but never published",
			first.Generation)
	}
	if d.Action != policy.ActionAllow {
		t.Fatalf("past expires_at the answer is %s, want allow", d.Action)
	}

	// The lifecycle column is still the sweep's to leave alone (one writer, and it is not the sweep), and the
	// marker is set: the transition is complete and the next tick has nothing to do.
	row, err := h.store.GetPolicy(ctx, "pol-temp")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if row.State != "active" {
		t.Fatalf("state = %q after the sweep, want active: the sweep never writes state", row.State)
	}
	if again, err := sw.Tick(ctx); err != nil || len(again) != 0 {
		t.Fatalf("second tick: announced %v, err %v, want nothing", again, err)
	}
}

// TestFailedRepublishKeepsThePolicyEnforced is the availability half of the same rule: a publication
// failure leaves the row unstamped so the next tick retries, and in the meantime the policy keeps
// doing its job. Stopping enforcement because a background job errored is the security hole; the
// bounded delay is the accepted cost.
func TestFailedRepublishKeepsThePolicyEnforced(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	expires := h.clock.Now().Add(10 * time.Minute)
	h.tempBlockingPolicy(t, "pol-temp", "incident block", "tmpexp.example.com", expires)
	if _, err := h.compiler().Compile(ctx); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	h.clock.Advance(11 * time.Minute)

	var logs bytes.Buffer
	sw := &expirysweep.Sweeper{
		Store:       h.store,
		Republisher: &compileRepublisher{c: h.compiler(), err: errors.New("snapshot directory is read-only")},
		Now:         h.clock.Now,
		Log:         slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})),
	}
	if _, err := sw.Tick(ctx); err == nil {
		t.Fatal("the tick reported success although the snapshot was never published")
	}
	if d := ask(t, h.dir); d.Action != policy.ActionNXDomain {
		t.Fatalf("the expired policy stopped enforcing (%s) after a failed publication: it must keep blocking until the transition completes", d.Action)
	}
	if !strings.Contains(logs.String(), "pol-temp") {
		t.Fatalf("the failure was not logged with the policy id; log:\n%s", logs.String())
	}
	due, err := h.store.ExpiredPolicies(ctx, h.clock.Now())
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(due) != 1 || due[0].ID != "pol-temp" {
		t.Fatalf("due = %+v, want pol-temp still due so the next tick retries", due)
	}

	// And the retry does land: same tick, working publisher, the answer changes.
	sw.Republisher = &compileRepublisher{c: h.compiler()}
	if _, err := sw.Tick(ctx); err != nil {
		t.Fatalf("retry tick: %v", err)
	}
	if d := ask(t, h.dir); d.Action != policy.ActionAllow {
		t.Fatalf("after the successful retry the answer is %s, want allow", d.Action)
	}
}
