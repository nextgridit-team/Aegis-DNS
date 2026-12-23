package app_test

// Tests for the evidence intake service: the per-record verdicts one response carries,
// the intake key that makes a resend a duplicate, the client stamp resolved at intake
// and never recomputed, the rate that is spent per credential, and the scope that sits
// outside the authority ladder - a feeder can submit but cannot read.

import (
	"context"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// evidenceRecord is one submitted record with the caller's overrides, so each test names
// only what it cares about.
func evidenceRecord(eventID string, mutate func(*app.EvidenceRecord)) app.EvidenceRecord {
	r := app.EvidenceRecord{
		Source: "edr", EventID: eventID,
		Time: "2026-12-22T09:00:00Z",
		Type: "alert", Severity: "high",
		Entities: []app.EvidenceEntity{{Type: "domain", Value: "malware.evidence.test"}},
	}
	if mutate != nil {
		mutate(&r)
	}
	return r
}

// feederPrincipal issues a real token for the given scopes and authenticates it, so the
// scope tests exercise the same issuance path aegisd does - including that admin issuance
// stamps the evidence scope the intake requires.
func feederPrincipal(t *testing.T, h *harness, agentID string, scopes []app.Scope) app.Principal {
	t.Helper()
	issued, err := h.services.Auth.IssueToken(h.ctx(h.admin, "POST /api/v1/auth/tokens"),
		app.TokenRequest{AgentID: agentID, Scopes: scopes})
	if err != nil {
		t.Fatalf("issue %s: %v", agentID, err)
	}
	p, err := h.services.Auth.Authenticate(context.Background(), issued.Secret)
	if err != nil {
		t.Fatalf("authenticate %s: %v", agentID, err)
	}
	return p
}

func TestEvidenceSubmitAnswersPerRecord(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/evidence")

	out, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{
		evidenceRecord("evt-1", nil),
		evidenceRecord("evt-1", nil), // a resend inside the same batch: the pair is held
		evidenceRecord("evt-2", func(r *app.EvidenceRecord) { r.Source = "sensor" }),
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if out.Accepted != 1 || out.Duplicates != 1 || out.Refused != 1 {
		t.Fatalf("accepted/duplicate/refused = %d/%d/%d, want 1/1/1", out.Accepted, out.Duplicates, out.Refused)
	}
	if len(out.Results) != 3 {
		t.Fatalf("results = %d, want one per record", len(out.Results))
	}
	if out.Results[0].Verdict != "accepted" || out.Results[0].ID == "" {
		t.Fatalf("record 0 = %+v, want an accepted verdict with the stored id", out.Results[0])
	}
	if out.Results[1].Verdict != "duplicate" || out.Results[1].ID != out.Results[0].ID {
		t.Fatalf("record 1 = %+v, want a duplicate verdict naming the held row's id", out.Results[1])
	}
	if out.Results[2].Verdict != "refused" || out.Results[2].Field != "records[2].source" {
		t.Fatalf("record 2 = %+v, want a refusal naming the field that failed", out.Results[2])
	}

	// A resend after the batch answers duplicate for the pair and stores nothing new.
	out, err = h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{evidenceRecord("evt-1", nil)})
	if err != nil {
		t.Fatalf("resend: %v", err)
	}
	if out.Duplicates != 1 || out.Accepted != 0 {
		t.Fatalf("resend accepted/duplicate = %d/%d, want 0/1", out.Accepted, out.Duplicates)
	}
	row, ok, err := h.store.LookupEvidence(context.Background(), "edr", "evt-1")
	if err != nil || !ok {
		t.Fatalf("lookup the stored pair: ok=%v err=%v", ok, err)
	}
	if row.ID != out.Results[0].ID {
		t.Fatalf("stored id = %s, want the id the verdict named (%s)", row.ID, out.Results[0].ID)
	}
}

func TestEvidenceStampsTheClientAtIntake(t *testing.T) {
	bindings := []config.ClientBinding{
		{ID: "desk-17", Tag: "guest", Prefixes: []string{"192.0.2.0/24"}},
		{ID: "desk-18", Tag: "staff", Prefixes: []string{"192.0.2.128/25"}},
	}
	// One identity handed to both the compiler and the services, and the same bindings
	// handed to the intake's index, exactly as aegisd wires them from one file read.
	h := newHarnessClients(t, nil, config.NewClientIdentity(bindings), func(d *app.Deps) {
		d.EvidenceClients = dns.NewClientIndex(bindings)
	})
	ctx := h.ctx(h.admin, "POST /api/v1/evidence")

	out, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{
		evidenceRecord("evt-client", func(r *app.EvidenceRecord) {
			// The more specific prefix wins: 192.0.2.200 is desk-18's, not desk-17's,
			// so the stamp names the client the answer path would name.
			r.Entities = []app.EvidenceEntity{{Type: "client", Value: "192.0.2.200"}}
		}),
		evidenceRecord("evt-unknown", func(r *app.EvidenceRecord) {
			// An address no binding holds is a value, not an error.
			r.Entities = []app.EvidenceEntity{{Type: "client", Value: "198.51.100.9"}}
		}),
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if out.Accepted != 2 {
		t.Fatalf("accepted = %d, want 2: an unknown client is a value, not an error", out.Accepted)
	}

	stamped, _, err := h.store.LookupEvidence(context.Background(), "edr", "evt-client")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if stamped.ClientID != "desk-18" || stamped.ClientTag != "staff" {
		t.Fatalf("stamp = %s/%s, want desk-18/staff: the most specific prefix wins", stamped.ClientID, stamped.ClientTag)
	}
	unknown, _, err := h.store.LookupEvidence(context.Background(), "edr", "evt-unknown")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if unknown.ClientID != "" || unknown.ClientTag != "" {
		t.Fatalf("unknown client stamped %s/%s, want no stamp", unknown.ClientID, unknown.ClientTag)
	}
}

func TestEvidenceRefusesTheFutureBeyondTheSkew(t *testing.T) {
	// A fixed clock, so "ahead of the receiving clock" is a number the test names.
	clock := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	h := newHarnessAt(t, func() time.Time { return clock })
	ctx := h.ctx(h.admin, "POST /api/v1/evidence")

	out, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{
		evidenceRecord("evt-future", func(r *app.EvidenceRecord) { r.Time = "2026-12-22T12:03:00Z" }),
		evidenceRecord("evt-too-far", func(r *app.EvidenceRecord) { r.Time = "2026-12-22T14:00:00Z" }),
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if out.Accepted != 1 {
		t.Fatalf("accepted = %d, want 1: a record inside the skew bound is on time", out.Accepted)
	}
	if out.Refused != 1 || out.Results[1].Field != "records[1].time" {
		t.Fatalf("record 1 = %+v, want a time refusal naming the field", out.Results[1])
	}
}

func TestEvidenceCanonicalisesEntityValues(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/evidence")

	out, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{
		evidenceRecord("evt-canonical", func(r *app.EvidenceRecord) {
			r.Entities = []app.EvidenceEntity{
				{Type: "domain", Value: "Mixed.CASE.example."},
				{Type: "address", Value: "::ffff:192.0.2.10"},
				{Type: "url", Value: "https://Example.COM/Payload?a=1"},
			}
		}),
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if out.Accepted != 1 {
		t.Fatalf("accepted = %d, want 1", out.Accepted)
	}
	row, _, err := h.store.LookupEvidence(context.Background(), "edr", "evt-canonical")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	want := map[string]string{
		"domain":  "mixed.case.example", // trailing dot and case fold: the same name is one value
		"address": "192.0.2.10",         // the 4-in-6 form folds, as the client index folds
		"url":     "https://example.com/Payload?a=1",
	}
	for _, e := range row.Entities {
		if want[e.Type] != e.Value {
			t.Errorf("entity %s stored as %q, want %q: the same endpoint must always store the same value", e.Type, e.Value, want[e.Type])
		}
	}
	if len(row.Entities) != len(want) {
		t.Fatalf("stored entities = %d, want %d", len(row.Entities), len(want))
	}
}

func TestEvidenceRateIsSpentPerCredential(t *testing.T) {
	h := newHarnessWith(t, nil, func(d *app.Deps) { d.EvidencePolicy = app.EvidencePolicy{RatePerMinute: 1} })
	ctx := h.ctx(h.admin, "POST /api/v1/evidence")

	if _, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{evidenceRecord("evt-rate-1", nil)}); err != nil {
		t.Fatalf("first record against a one-record rate: %v", err)
	}
	_, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{evidenceRecord("evt-rate-2", nil)})
	if err == nil {
		t.Fatal("a second record against a one-record rate was allowed")
	}
	if code := app.CodeOf(err); code != app.CodeRateLimited {
		t.Fatalf("refusal code = %q, want rate_limited", code)
	}
	// The refused record stored nothing: the rate is a bound on the surface, not a
	// best-effort drop inside a stored batch.
	if _, ok, lerr := h.store.LookupEvidence(context.Background(), "edr", "evt-rate-2"); lerr != nil || ok {
		t.Fatalf("the refused record stored: ok=%v err=%v", ok, lerr)
	}

	// The refusal is a counter in the status read, named by credential, and a second
	// credential gets a second bucket: the bound is per submitter, not per fleet.
	feeder := feederPrincipal(t, h, "other-feeder", []app.Scope{app.ScopeEvidence})
	if _, err := h.services.Evidence.SubmitEvidence(h.ctx(feeder, "POST /api/v1/evidence"),
		[]app.EvidenceRecord{evidenceRecord("evt-rate-other", nil)}); err != nil {
		t.Fatalf("a second credential's first record: %v", err)
	}
	status, err := h.services.Intelligence.PublishStatus(h.ctx(h.admin, "GET /api/v1/status"))
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.Evidence == nil {
		t.Fatal("the status read carries no evidence section")
	}
	if status.Evidence.RateRefusals != 1 {
		t.Fatalf("rate_refusals = %d, want 1", status.Evidence.RateRefusals)
	}
	if len(status.Evidence.RateRefusalsByCred) != 1 {
		t.Fatalf("refusals are counted per credential: %v", status.Evidence.RateRefusalsByCred)
	}
}

func TestEvidenceScopeFeedsWithoutReading(t *testing.T) {
	h := newHarness(t)
	feeder := feederPrincipal(t, h, "evidence-feeder", []app.Scope{app.ScopeEvidence})
	feed := h.ctx(feeder, "POST /api/v1/evidence")

	if _, err := h.services.Evidence.SubmitEvidence(feed, []app.EvidenceRecord{evidenceRecord("evt-scope", nil)}); err != nil {
		t.Fatalf("an evidence credential must be able to feed: %v", err)
	}

	// The satellite property: the same credential cannot read what anyone queried. A
	// read surface refuses it, and the audit chain records the denial.
	if _, err := h.services.Queries.ListQueries(h.ctx(feeder, "GET /api/v1/queries"), app.QueryFilter{}); err == nil {
		t.Fatal("a feeder credential was allowed to read the query log: evidence must imply nothing, not even read")
	} else if code := app.CodeOf(err); code != app.CodeForbidden {
		t.Fatalf("the read refusal code = %q, want forbidden", code)
	}

	// The ladder direction: a read credential cannot feed.
	reader := feederPrincipal(t, h, "read-only", []app.Scope{app.ScopeRead})
	if _, err := h.services.Evidence.SubmitEvidence(h.ctx(reader, "POST /api/v1/evidence"),
		[]app.EvidenceRecord{evidenceRecord("evt-scope-read", nil)}); err == nil {
		t.Fatal("a read credential was allowed to feed")
	} else if code := app.CodeOf(err); code != app.CodeForbidden {
		t.Fatalf("the feed refusal code = %q, want forbidden", code)
	}
}

func TestEvidenceReceivedEventFiresOnlyForStoredRows(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/evidence")

	sub, err := h.bus.Subscribe(0, events.SubscribeOptions{Buffer: 8})
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Close()

	// Two submits: the first stores one row and fires; the second is a duplicate that
	// stores nothing and must fire nothing - the event means a row exists.
	if _, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{evidenceRecord("evt-bus", nil)}); err != nil {
		t.Fatalf("submit: %v", err)
	}
	if _, err := h.services.Evidence.SubmitEvidence(ctx, []app.EvidenceRecord{evidenceRecord("evt-bus", nil)}); err != nil {
		t.Fatalf("resend: %v", err)
	}
	var seen int
	for {
		select {
		case e := <-sub.C():
			if e.Type != events.TypeEvidenceReceived {
				t.Fatalf("event %q arrived on the subscription", e.Type)
			}
			seen++
			continue
		case <-time.After(300 * time.Millisecond):
		}
		break
	}
	if seen != 1 {
		t.Fatalf("evidence.received fired %d times, want 1: a duplicate stores nothing and announces nothing", seen)
	}
}
