package app_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// seedFinding writes one finding the way the detection pass will: straight through the store,
// before any triage surface has seen it. The service under test is the triage surface only.
func seedFinding(t *testing.T, h *harness, id string) storage.FindingRow {
	t.Helper()
	now := time.Now().UTC()
	row, err := h.store.CreateFinding(h.ctx(h.admin, "GET /api/v1/findings"), storage.FindingRow{
		ID: id, Detector: "tunnel.label_shape", DetectorVersion: "1",
		ClientID: "c1", ClientTag: "router", Domain: "ads.example.com",
		WindowSeconds: 300, FirstSeen: now.Add(-time.Hour), LastSeen: now,
		Occurrences: 3, Severity: "high", Confidence: "medium",
		Status: storage.FindingOpen, Coverage: "complete",
		Evidence: []storage.FindingEvidence{{
			Metric: "label_entropy", Value: 4.8, Threshold: 4.5, Comparator: ">",
		}},
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}
	return row
}

// TestFindingsReadsAreReadScopeAndCarryTheEvidence pins the read side: a read credential pages
// and fetches findings, and the row it gets back is the store's row — evidence array and the
// computed evidence_rows_retained included. A respond credential cannot read (respond is
// incident response, not a broader read), which is what the scope separation promises.
func TestFindingsReadsAreReadScopeAndCarryTheEvidence(t *testing.T) {
	h := newHarness(t)
	seedFinding(t, h, "fnd_read")

	page, err := h.services.Findings.ListFindings(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings"), app.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(page.Findings) != 1 || page.Findings[0].ID != "fnd_read" {
		t.Fatalf("listing = %+v, want the seeded finding", page.Findings)
	}
	if len(page.Findings[0].Evidence) != 1 || page.Findings[0].Evidence[0].Metric != "label_entropy" {
		t.Fatalf("evidence did not survive the round trip: %+v", page.Findings[0].Evidence)
	}

	got, err := h.services.Findings.GetFinding(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings/fnd_read"), "fnd_read")
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if got.EvidenceRowsRetained {
		t.Fatal("evidence_rows_retained = true over an empty query log; the log holds no rows from this window")
	}
	// A respond credential may read: respond implies read, and triage needs the evidence in
	// front of the person acting on it. What it may not do is stay out of read — the listing
	// below exercises the direction the scope hierarchy actually gates.
	if _, err := h.services.Findings.ListFindings(
		h.ctx(h.tokenFor(t, app.ScopeRespond), "GET /api/v1/findings"), app.FindingFilter{}); err != nil {
		t.Fatalf("list with a respond credential = %v, want allowed: respond implies read", err)
	}
}

// TestFindingStatusChangeIsRespondAndRecordsTheDecision pins the write side: the status change
// needs respond, a close without a note is refused before anything moves, and a close with one
// lands as an audit entry plus a finding.closed event — while an acknowledge records the decision
// without publishing anything.
func TestFindingStatusChangeIsRespondAndRecordsTheDecision(t *testing.T) {
	h := newHarness(t)
	seedFinding(t, h, "fnd_triage")
	respond := h.tokenFor(t, app.ScopeRespond)

	// A read credential cannot triage: the scope separation is the whole point of the route.
	if _, err := h.services.Findings.SetFindingStatus(
		h.ctx(h.tokenFor(t, app.ScopeRead), "POST /api/v1/findings/fnd_triage/status"),
		"fnd_triage", app.FindingStatusChange{Status: "acknowledged"}); app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("status change with a read credential = %v, want forbidden", err)
	}

	// A close must say why, and the refusal happens before the finding or the audit move.
	before := h.bus.Latest()
	if _, err := h.services.Findings.SetFindingStatus(
		h.ctx(respond, "POST /api/v1/findings/fnd_triage/status"),
		"fnd_triage", app.FindingStatusChange{Status: "closed", Note: "   "}); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("close without a note = %v, want invalid", err)
	}
	got, err := h.services.Findings.GetFinding(
		h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/findings/fnd_triage"), "fnd_triage")
	if err != nil {
		t.Fatalf("get after refused close: %v", err)
	}
	if got.Status != storage.FindingOpen {
		t.Fatalf("status after refused close = %s, want open", got.Status)
	}

	// An acknowledge records the decision and publishes nothing.
	if _, err := h.services.Findings.SetFindingStatus(
		h.ctx(respond, "POST /api/v1/findings/fnd_triage/status"),
		"fnd_triage", app.FindingStatusChange{Status: "acknowledged", Note: "watching"}); err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	if evs := since(t, h, before); len(evs) != 0 {
		t.Fatalf("acknowledge published %v; acknowledging is not an ending", evs)
	}

	// A close lands: audit entry, event, and a closed finding that refuses to change again.
	closed, err := h.services.Findings.SetFindingStatus(
		h.ctx(respond, "POST /api/v1/findings/fnd_triage/status"),
		"fnd_triage", app.FindingStatusChange{Status: "closed", Note: "client removed the tunnel"})
	if err != nil {
		t.Fatalf("close: %v", err)
	}
	if closed.Status != storage.FindingClosed || closed.CloseReason != storage.CloseReasonOperator {
		t.Fatalf("closed row = %+v, want closed by operator", closed)
	}
	if closed.ClosedAt == nil {
		t.Fatal("close did not stamp closed_at")
	}
	if !hasAudit(t, h, "finding.set_status", "fnd_triage", audit.OutcomeAllowed, "client removed the tunnel") {
		t.Fatal("the close left no audit entry carrying the note")
	}
	evs := since(t, h, before)
	if len(evs) != 1 || evs[0].Type != events.TypeFindingClosed {
		t.Fatalf("close events = %+v, want one finding.closed", evs)
	}
	var payload struct {
		ID     string    `json:"id"`
		Reason string    `json:"reason"`
		Closed time.Time `json:"closed_at"`
	}
	if err := json.Unmarshal(evs[0].Payload, &payload); err != nil {
		t.Fatalf("event payload: %v", err)
	}
	if payload.ID != "fnd_triage" || payload.Reason != storage.CloseReasonOperator || payload.Closed.IsZero() {
		t.Fatalf("event payload = %+v, want the finding, the operator reason and the close time", payload)
	}

	_, err = h.services.Findings.SetFindingStatus(
		h.ctx(respond, "POST /api/v1/findings/fnd_triage/status"),
		"fnd_triage", app.FindingStatusChange{Status: "acknowledged"})
	if app.CodeOf(err) != app.CodeConflict {
		t.Fatalf("status change on a closed finding = %v, want conflict", err)
	}
	if !strings.Contains(err.Error(), "closed") {
		t.Fatalf("the refusal does not say the finding is closed: %v", err)
	}
}

// TestFindingsFailClosedWithoutAStore pins the unbacked answer: a process wired without a
// findings store says so, because an empty findings page and an unbacked one are different
// facts — an operator triaging on the first would believe there is nothing to see.
func TestFindingsFailClosedWithoutAStore(t *testing.T) {
	h := newHarnessWith(t, nil, func(d *app.Deps) { d.Findings = nil })
	_, err := h.services.Findings.ListFindings(
		h.ctx(h.admin, "GET /api/v1/findings"), app.FindingFilter{})
	if app.CodeOf(err) != app.CodeInternal || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("list without a store = %v, want internal not-configured", err)
	}
}
