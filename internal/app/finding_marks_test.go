package app_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func markExpected(h *harness, token app.Principal, id string, e app.FindingExpectation) (storage.FindingMark, error) {
	return h.services.Findings.MarkFindingExpected(h.ctx(token, "POST /api/v1/findings/"+id+"/expected"), id, e)
}

func expected(t *testing.T, h *harness) []storage.FindingMark {
	t.Helper()
	page, err := h.services.Findings.ListExpectedFindings(h.ctx(h.tokenFor(t, app.ScopeRead), "GET /api/v1/expected-findings"), app.FindingMarkFilter{})
	if err != nil {
		t.Fatalf("list expected: %v", err)
	}
	return page.Marks
}

// TestMarkingAFindingIsAdminAndAudited pins who may hide behaviour and what is left behind.
func TestMarkingAFindingIsAdminAndAudited(t *testing.T) {
	h := newHarness(t)
	seedFinding(t, h, "fnd_1")
	known := app.FindingExpectation{Note: "  the heating controller  "}
	if _, err := markExpected(h, h.tokenFor(t, app.ScopeRespond), "fnd_1", known); app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("a respond credential marked a finding: %v", err)
	}
	if !hasAudit(t, h, "finding.mark_expected", "fnd_1", audit.OutcomeDenied, "") {
		t.Error("the refusal is not in the audit log")
	}
	before := h.bus.Latest()
	m, err := markExpected(h, h.admin, "fnd_1", known)
	if err != nil {
		t.Fatal(err)
	}
	if m.Note != "the heating controller" || m.Severity != "high" || m.ExpiresAt.Sub(m.MarkedAt) != app.DefaultMarkTTL {
		t.Errorf("mark %+v, want the note, the finding's severity and the default time", m)
	}
	if !hasAudit(t, h, "finding.mark_expected", "fnd_1", audit.OutcomeAllowed, m.ID) ||
		!hasAudit(t, h, "finding.mark_expected", "fnd_1", audit.OutcomeAllowed, "severity high: the heating controller") {
		t.Error("the audit log does not name the mark, its severity and the reason")
	}
	if evs := since(t, h, before); len(evs) != 1 || evs[0].Type != events.TypeFindingClosed {
		t.Errorf("events %+v, want one finding.closed", evs)
	}
	// Marking the closed finding again renews the mark and ends nothing.
	before = h.bus.Latest()
	if again, err := markExpected(h, h.admin, "fnd_1", app.FindingExpectation{Note: "n", TTL: app.MaxMarkTTL}); err != nil || again.ID != m.ID {
		t.Errorf("renewal: %+v, %v", again, err)
	}
	if evs := since(t, h, before); len(evs) != 0 {
		t.Errorf("the renewal published %+v", evs)
	}
	if got := expected(t, h); len(got) != 1 {
		t.Errorf("%d marks listed, want one", len(got))
	}
}

func TestMarksThatAreRefused(t *testing.T) {
	h := newHarness(t)
	seedFinding(t, h, "fnd_1")
	for name, tc := range map[string]struct {
		id   string
		e    app.FindingExpectation
		want string
	}{
		"no note":       {"fnd_1", app.FindingExpectation{Note: " \n"}, app.CodeInvalidArgument},
		"a long note":   {"fnd_1", app.FindingExpectation{Note: strings.Repeat("n", 501)}, app.CodeInvalidArgument},
		"too long":      {"fnd_1", app.FindingExpectation{Note: "n", TTL: app.MaxMarkTTL + time.Second}, app.CodeInvalidArgument},
		"too short":     {"fnd_1", app.FindingExpectation{Note: "n", TTL: time.Second}, app.CodeInvalidArgument},
		"negative time": {"fnd_1", app.FindingExpectation{Note: "n", TTL: -time.Hour}, app.CodeInvalidArgument},
		"no finding":    {"fnd_none", app.FindingExpectation{Note: "n"}, app.CodeNotFound},
	} {
		if _, err := markExpected(h, h.admin, tc.id, tc.e); app.CodeOf(err) != tc.want {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		}
	}
	if len(expected(t, h)) != 0 {
		t.Error("a refused mark was stored")
	}
}

func TestRemovingAMarkNeedsRespond(t *testing.T) {
	h := newHarness(t)
	seedFinding(t, h, "fnd_1")
	m, err := markExpected(h, h.admin, "fnd_1", app.FindingExpectation{Note: "n"})
	if err != nil {
		t.Fatal(err)
	}
	remove := func(scope app.Scope) error {
		return h.services.Findings.RemoveExpectedFinding(h.ctx(h.tokenFor(t, scope), "DELETE /api/v1/expected-findings/"+m.ID), m.ID)
	}
	if err := remove(app.ScopeRead); app.CodeOf(err) != app.CodeForbidden {
		t.Errorf("a read credential removed a mark: %v", err)
	}
	if err := remove(app.ScopeRespond); err != nil || len(expected(t, h)) != 0 {
		t.Errorf("remove: %v", err)
	}
	if !hasAudit(t, h, "finding.remove_expected", m.ID, audit.OutcomeAllowed, "") {
		t.Error("the removal is not in the audit log")
	}
	if err := remove(app.ScopeRespond); app.CodeOf(err) != app.CodeNotFound {
		t.Errorf("removing it again: %v", err)
	}
}

func TestMarksArePaged(t *testing.T) {
	h := newHarness(t)
	for i := range 3 {
		row := seedFinding(t, h, fmt.Sprint("fnd_", i))
		if _, err := h.store.DB().Exec(`UPDATE findings SET domain = ? WHERE id = ?`, fmt.Sprint("d", i, ".example.com"), row.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := markExpected(h, h.admin, row.ID, app.FindingExpectation{Note: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	seen, pages := map[string]bool{}, 0
	for f := (app.FindingMarkFilter{Limit: 2}); ; pages++ {
		page, err := h.services.Findings.ListExpectedFindings(h.ctx(h.admin, "GET /api/v1/expected-findings"), f)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Marks) > f.Limit {
			t.Errorf("a page of %d marks, want at most %d", len(page.Marks), f.Limit)
		}
		for _, m := range page.Marks {
			seen[m.Domain] = true
		}
		if f.Cursor = page.Next; f.Cursor == "" {
			break
		}
	}
	if len(seen) != 3 || pages != 1 {
		t.Errorf("saw %v over %d further pages, want three marks on two pages", seen, pages)
	}
}

// TestAnExpiredMarkIsRemovedAndAuditedOnce pins the expiry record.
func TestAnExpiredMarkIsRemovedAndAuditedOnce(t *testing.T) {
	now := time.Now().UTC()
	var deps app.Deps
	h := newHarnessWith(t, func() time.Time { return now }, func(d *app.Deps) { deps = *d })
	seedFinding(t, h, "fnd_1")
	m, err := markExpected(h, h.admin, "fnd_1", app.FindingExpectation{Note: "n", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	expirer := app.NewMarkExpirer(deps, nil)
	records := func() int {
		page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Action: "finding.expected_expired"})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Entries {
			if e.ObjectID != m.ID || e.ActorKind != "system" {
				t.Errorf("audit entry %+v, want a system action on %s", e, m.ID)
			}
		}
		return len(page.Entries)
	}
	for _, step := range []struct {
		wait time.Duration
		want int
	}{{59 * time.Minute, 0}, {time.Minute, 1}, {time.Minute, 1}} {
		now = now.Add(step.wait)
		if err := expirer.Tick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := records(); got != step.want {
			t.Errorf("%d expiry records at %s, want %d", got, now, step.want)
		}
	}
	if left, err := h.store.ExpiredFindingMarks(context.Background(), now.Add(time.Hour)); err != nil || len(left) != 0 {
		t.Errorf("%d marks left (%v)", len(left), err)
	}
}
