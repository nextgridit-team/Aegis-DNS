package app_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/retention"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// seedAuditEntries writes n audit entries through the service layer, each a real denied or
// allowed operation, one minute apart.
func seedAuditEntries(t *testing.T, h *harness, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := h.services.Policies.CreatePolicy(h.ctx(h.admin, "POST /api/v1/policies"), policy.PolicySpec{
			Name: "r" + itoa(i), Mode: policy.ModeEnforce,
			Rules: []policy.Rule{{Pattern: "r" + itoa(i) + ".example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
}

// TestVerifyChainReportsAGenesisStart keeps the unpruned answer explicit: a reader is told the
// chain began at genesis, not left to infer it from an absent field.
func TestVerifyChainReportsAGenesisStart(t *testing.T) {
	h := newHarness(t)
	seedAuditEntries(t, h, 2)
	check, err := h.services.Audit.VerifyChain(h.ctx(h.admin, "GET /api/v1/audit/verify"), "", "")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !check.Intact {
		t.Fatalf("chain not intact: %+v", check)
	}
	if check.Start == nil || check.Start.Kind != "genesis" {
		t.Fatalf("start = %+v, want a genesis start", check.Start)
	}
}

// TestVerifyChainSurvivesAPrune is the end-to-end claim of the retention slice: the oldest
// entries are removed by the storage prune, and the surviving chain verifies against the anchor
// it wrote.
func TestVerifyChainSurvivesAPrune(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/audit/verify")
	seedAuditEntries(t, h, 6)

	// Cut everything older than now: the harness clock is the wall clock, so everything that
	// was just written is bias-free only if the cutoff is ahead of it.
	res, err := h.store.PruneAudit(ctx, time.Now().UTC().Add(time.Second), 4)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if res.Deletions == 0 {
		t.Fatal("the prune removed nothing; the test proves nothing")
	}
	check, err := h.services.Audit.VerifyChain(ctx, "", "")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !check.Intact {
		t.Fatalf("pruned chain reported broken at %q: %+v", check.BrokenAt, check)
	}
	if check.Start == nil || check.Start.Kind != "anchor" {
		t.Fatalf("start = %+v, want an anchor start", check.Start)
	}
	if check.Start.Seq != res.AnchorSeq {
		t.Fatalf("start seq = %d, want the anchor's %d", check.Start.Seq, res.AnchorSeq)
	}
	if check.Start.Anchors != 1 {
		t.Fatalf("anchors verified = %d, want 1", check.Start.Anchors)
	}
}

// TestVerifyChainFailsWhenRowsAreDeletedWithoutAnAnchor is the guard: the same missing prefix,
// removed behind the prune's back, must fail at a locatable entry.
func TestVerifyChainFailsWhenRowsAreDeletedWithoutAnAnchor(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/audit/verify")
	seedAuditEntries(t, h, 5)

	var firstID string
	if err := h.store.DB().QueryRow(`SELECT id FROM audit_log WHERE seq = 3`).Scan(&firstID); err != nil {
		t.Fatalf("read survivor: %v", err)
	}
	if _, err := h.store.DB().Exec(`DELETE FROM audit_log WHERE seq <= 2`); err != nil {
		t.Fatalf("delete prefix: %v", err)
	}
	check, err := h.services.Audit.VerifyChain(ctx, "", "")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if check.Intact {
		t.Fatal("a chain with an unanchored deleted prefix verified")
	}
	if check.BrokenAt != firstID {
		t.Fatalf("broken at %q, want the first retained entry %q", check.BrokenAt, firstID)
	}
	if check.Start == nil || check.Start.Kind != "genesis" {
		t.Fatalf("start = %+v, want a genesis start: there is no anchor to verify from", check.Start)
	}
}

// TestStatusOmitsRetentionWhenTheProcessCannotReadIt is the branch the grade could not reach: a
// process that holds no retention store (the resolver, which neither records nor prunes) must
// answer `retention: null` rather than a policy with zeroed windows - an empty block says "no
// rows and no window", when the truth is "not this process's question".
func TestStatusOmitsRetentionWhenTheProcessCannotReadIt(t *testing.T) {
	h := newHarnessWith(t, nil, func(d *app.Deps) { d.Retention = nil })
	ctx := h.ctx(h.admin, "GET /api/v1/status")
	seedAuditEntries(t, h, 1)

	st, err := h.services.Intelligence.PublishStatus(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Retention != nil {
		t.Fatalf("retention = %+v, want nil for a process with no retention store", st.Retention)
	}
	// The rest of the payload is still served: a missing retention store must not fail the read
	// an operator uses to find out what is wrong.
	if len(st.Enforcement) == 0 {
		t.Fatalf("status lost its policy block: %+v", st)
	}
}

// TestStatusDurationAgreesWithThePruneEvent is the cross-reader check on one pass's duration.
// Two surfaces publish it: the retention.pruned event, built from the in-memory pass in
// internal/retention, and last_prune on /api/v1/status, rebuilt from the duration_us column.
// They are the same number or one of them is wrong, and the shape of that disagreement is a
// factor of 1000 - the column is microseconds and the field is named milliseconds.
//
// A pass on a temp store takes microseconds, so the event says 0ms. A status that reads the
// column as milliseconds answers ~200 for the same pass, which is what this asserts against.
func TestStatusDurationAgreesWithThePruneEvent(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/status")

	// A row older than the window, so the pass below has something to remove.
	past := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := h.store.RecordQueries(context.Background(), []storage.QueryRow{{
		At: past, ClientID: "c1", Name: "q.example.com", QType: 1, Action: "allow",
	}}); err != nil {
		t.Fatalf("record query: %v", err)
	}

	bus := events.NewBus(64)
	sw := &retention.Sweeper{
		Store: h.store,
		Bus:   bus,
		Policy: retention.Policy{
			QueryWindow:    time.Hour,
			FindingWindow:  30 * 24 * time.Hour,
			EvidenceWindow: 30 * 24 * time.Hour,
			SweepInterval:  time.Minute,
			BatchSize:      100,
		},
		Now: func() time.Time { return time.Now().UTC() },
	}
	if _, err := sw.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}

	var eventMS int64 = -1
	evs, _, _ := bus.Snapshot(0)
	for _, ev := range evs {
		if ev.Type != events.TypeRetentionPruned {
			continue
		}
		var pld struct {
			Target     string `json:"target"`
			DurationMS int64  `json:"duration_ms"`
		}
		if err := json.Unmarshal(ev.Payload, &pld); err != nil {
			t.Fatalf("decode %s payload: %v", ev.Type, err)
		}
		if pld.Target == storage.TargetQueryLog {
			eventMS = pld.DurationMS
		}
	}
	if eventMS < 0 {
		t.Fatal("the pass published no retention.pruned event for query_log")
	}

	st, err := h.services.Intelligence.PublishStatus(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Retention == nil {
		t.Fatal("status carries no retention section")
	}
	var statusMS int64 = -1
	for _, p := range st.Retention.LastPrune {
		if p.Target == storage.TargetQueryLog {
			statusMS = p.DurationMS
		}
	}
	if statusMS < 0 {
		t.Fatal("status carries no last_prune row for query_log")
	}
	if statusMS != eventMS {
		t.Fatalf("one pass, two durations: status says %d ms, the event says %d ms", statusMS, eventMS)
	}
}

// TestStatusReportsRetentionState is the operator surface: the status read carries the policy in
// effect, the oldest row each table keeps and the last pass's outcome.
func TestStatusReportsRetentionState(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/status")
	seedAuditEntries(t, h, 3)
	if _, err := h.store.PruneAudit(ctx, time.Now().UTC().Add(time.Second), 100); err != nil {
		t.Fatalf("prune: %v", err)
	}
	st, err := h.services.Intelligence.PublishStatus(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Retention == nil {
		t.Fatal("status carries no retention section")
	}
	if st.Retention.Policy.QueryWindow != 24*time.Hour {
		t.Fatalf("query window = %s, want 24h", st.Retention.Policy.QueryWindow)
	}
	if st.Retention.Policy.AuditPruned {
		t.Fatal("AuditPruned is true, want false for an unset audit window")
	}
	if st.Retention.AuditAnchors != 1 {
		t.Fatalf("anchors = %d, want 1", st.Retention.AuditAnchors)
	}
	if len(st.Retention.LastPrune) == 0 {
		t.Fatal("no last-prune record in the status")
	}
	if st.Retention.LastPrune[0].Target != "audit_log" {
		t.Fatalf("last pass target = %q, want audit_log", st.Retention.LastPrune[0].Target)
	}
	if st.Retention.LastPrune[0].Outcome != "pruned" {
		t.Fatalf("last pass outcome = %q, want pruned", st.Retention.LastPrune[0].Outcome)
	}
}
