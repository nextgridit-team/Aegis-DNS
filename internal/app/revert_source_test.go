package app_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
)

// feedOnWire registers an enabled feed against a local document and syncs it, leaving its
// entries stored the way a scheduled sync would.
func feedOnWire(t *testing.T, h *harness, name, body string) app.Feed {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	ctx := h.ctx(h.admin, "POST /api/v1/feeds")
	feed, err := h.services.Intelligence.CreateFeed(ctx, app.FeedSpec{
		Name: name, URL: srv.URL, Dialect: "hosts", Category: "ads",
		License: "operator-supplied", TermsURL: "https://example.com/terms",
		AckBy: "test", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("create feed: %v", err)
	}
	if _, err := h.services.Intelligence.SyncFeed(ctx, feed.ID); err != nil {
		t.Fatalf("sync feed: %v", err)
	}
	return feed
}

// TestRevertRefusedForFeedHeldRuleAndRemedyIsTrue covers the source a policy-only guard missed:
// a feed's stored entries compile back into the next publish just as a policy's rules do. The
// refusal names the feed, its hint offers only remedies this build can perform, and the promise
// that a publish cannot restore the rule is tested end to end.
func TestRevertRefusedForFeedHeldRuleAndRemedyIsTrue(t *testing.T) {
	h := newHarness(t)
	admin := h.ctx(h.admin, "POST /api/v1/policies")

	_ = h.activePolicy(t, specFor("baseline", "old.example.com"))
	target, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || target.Generation == 0 {
		t.Fatalf("baseline generation: %+v err=%v", target, err)
	}
	feed := feedOnWire(t, h, "feed-block", "0.0.0.0 feed.example.com\n")
	if _, err := h.services.Intelligence.Publish(admin); err != nil {
		t.Fatalf("publish with feed: %v", err)
	}

	_, err = h.services.Policies.RevertRuleset(admin, target.Generation)
	if code := app.CodeOf(err); code != app.CodeRevertBlockedByPolicy {
		t.Fatalf("revert code = %q (%v), want %q", code, err, app.CodeRevertBlockedByPolicy)
	}
	var ae *app.Error
	if !errors.As(err, &ae) {
		t.Fatalf("refusal is not an app.Error: %T", err)
	}
	if len(ae.Blockers) != 1 || ae.Blockers[0].Kind != "feed" || ae.Blockers[0].ID != feed.ID || ae.Blockers[0].Name != "feed-block" {
		t.Fatalf("blockers = %+v, want feed %s (feed-block)", ae.Blockers, feed.ID)
	}
	if len(ae.Blockers[0].Rules) != 1 || ae.Blockers[0].Rules[0].Pattern != "feed.example.com" {
		t.Fatalf("blocker rules = %+v, want feed.example.com", ae.Blockers[0].Rules)
	}
	if !strings.Contains(ae.Hint, "sync it again") || !strings.Contains(ae.Hint, "unregister the feed") {
		t.Fatalf("hint = %q, want the feed remedy", ae.Hint)
	}

	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Action: "generation.revert"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	denied := false
	for _, e := range page.Entries {
		if e.Outcome == audit.OutcomeDenied && e.ObjectID == strconv.FormatUint(target.Generation, 10) &&
			strings.Contains(e.Reason, "feed "+feed.ID) {
			denied = true
		}
	}
	if !denied {
		t.Fatalf("refused revert has no denial naming the feed: %+v", page.Entries)
	}

	if err := h.services.Intelligence.DeleteFeed(admin, feed.ID); err != nil {
		t.Fatalf("unregister feed: %v", err)
	}
	report, err := h.services.Policies.RevertRuleset(admin, target.Generation)
	if err != nil {
		t.Fatalf("revert after unregistering the feed: %v", err)
	}
	if report.RulesRestored != target.Rules {
		t.Fatalf("rules_restored = %d, want %d", report.RulesRestored, target.Rules)
	}
	if _, err := h.services.Intelligence.Publish(admin); err != nil {
		t.Fatalf("publish after revert: %v", err)
	}
	after, err := h.compiler.LatestGeneration(context.Background())
	if err != nil {
		t.Fatalf("generation after publish: %v", err)
	}
	if after.Generation != report.ToGeneration {
		t.Fatalf("publish after the revert moved to generation %d; the feed rule came back", after.Generation)
	}
	if after.Rules != target.Rules {
		t.Fatalf("publish after the revert carries %d rules, want %d", after.Rules, target.Rules)
	}
}

// TestRevertUnreadablePolicyIsNotMissingGeneration separates a real absence from a store or
// decode failure: an existing generation whose candidate rules cannot be read must not be
// reported as "no generation with id".
func TestRevertUnreadablePolicyIsNotMissingGeneration(t *testing.T) {
	h := newHarness(t)
	admin := h.ctx(h.admin, "POST /api/v1/policies")

	_ = h.activePolicy(t, specFor("baseline", "old.example.com"))
	target, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || target.Generation == 0 {
		t.Fatalf("baseline generation: %+v err=%v", target, err)
	}
	added := h.activePolicy(t, specFor("added-block", "new.example.com"))
	if _, err := h.store.DB().Exec(`UPDATE policies SET rules_json = '{' WHERE id = ?`, added.ID); err != nil {
		t.Fatalf("corrupt rules_json: %v", err)
	}

	_, err = h.services.Policies.RevertRuleset(admin, target.Generation)
	if code := app.CodeOf(err); code != app.CodeInternal {
		t.Fatalf("revert over undecodable rules = %q (%v), want %q", code, err, app.CodeInternal)
	}
	if msg := err.Error(); !strings.Contains(msg, "decode") || strings.Contains(msg, "no generation") {
		t.Fatalf("error = %q, want the decode cause and not a missing-generation claim", msg)
	}

	_, err = h.services.Policies.RevertRuleset(admin, 99999)
	if code := app.CodeOf(err); code != app.CodeNotFound {
		t.Fatalf("revert to a generation that does not exist = %q (%v), want %q", code, err, app.CodeNotFound)
	}
}

// failingAuditStore refuses every append, so the caller sees that a security-relevant decision
// left no chain entry instead of being told the operation was simply refused.
type failingAuditStore struct{ app.AuditStore }

func (failingAuditStore) AppendAudit(context.Context, audit.Entry) (audit.Entry, error) {
	return audit.Entry{}, errors.New("audit chain unwritable")
}

// TestRevertRefusalThatCannotBeAuditedIsReported proves a refusal does not return 409 while its
// denial silently vanishes from the chain: the audit failure is the error the caller gets.
func TestRevertRefusalThatCannotBeAuditedIsReported(t *testing.T) {
	h := newHarness(t)
	admin := h.ctx(h.admin, "POST /api/v1/policies")

	_ = h.activePolicy(t, specFor("baseline", "old.example.com"))
	target, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || target.Generation == 0 {
		t.Fatalf("baseline generation: %+v err=%v", target, err)
	}
	_ = h.activePolicy(t, specFor("added-block", "new.example.com"))

	broken, err := app.New(app.Deps{
		Feeds: h.store, Policies: h.store, Audit: failingAuditStore{h.store}, Queries: h.store,
		Tokens: h.store, System: h.store, Publisher: h.compiler, Auth: nil,
		Syncer:      ingest.NewSyncer(h.store, ingest.NewFetcher("test"), ingest.NewHostsAdapter, time.Now),
		Idempotency: h.store, Approvals: h.store, Webhooks: h.store, Evidence: h.store, ApprovalTTL: time.Hour,
		Now: func() time.Time { return time.Now().UTC() }, CompilerVersion: "0.1.0", MaxTempTTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	_, err = broken.Policies.RevertRuleset(admin, target.Generation)
	if code := app.CodeOf(err); code != app.CodeInternal {
		t.Fatalf("revert with an unwritable audit chain = %q (%v), want %q", code, err, app.CodeInternal)
	}
	if !strings.Contains(err.Error(), "audit entry could not be written") {
		t.Fatalf("error = %q, want the audit cause", err)
	}
}

// TestRevertAuditNamesRequestedAndPublishedGenerations pins the meaning of the audit object: it
// is the generation the operator asserted, on denial and success alike, and the success reason
// names what was published. The runbook describes exactly this.
func TestRevertAuditNamesRequestedAndPublishedGenerations(t *testing.T) {
	h := newHarness(t)
	admin := h.ctx(h.admin, "POST /api/v1/policies")

	_ = h.activePolicy(t, specFor("baseline", "old.example.com"))
	target, err := h.compiler.LatestGeneration(context.Background())
	if err != nil || target.Generation == 0 {
		t.Fatalf("baseline generation: %+v err=%v", target, err)
	}
	_ = h.activePolicy(t, specFor("added-block", "new.example.com"))

	report, err := h.services.Policies.RevertRuleset(admin, target.Generation)
	if err == nil {
		t.Fatalf("revert = %+v, want a refusal first", report)
	}
	added, err := h.store.ActivePolicies(context.Background())
	if err != nil {
		t.Fatalf("active policies: %v", err)
	}
	for _, p := range added {
		if p.Name == "added-block" {
			if err := h.services.Policies.DeletePolicy(admin, p.ID); err != nil {
				t.Fatalf("revoke: %v", err)
			}
		}
	}
	report, err = h.services.Policies.RevertRuleset(admin, target.Generation)
	if err != nil {
		t.Fatalf("revert after revoke: %v", err)
	}

	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Action: "generation.revert"})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	var denied, allowed *audit.Entry
	for i := range page.Entries {
		e := page.Entries[i]
		if e.ObjectID != strconv.FormatUint(target.Generation, 10) {
			continue
		}
		switch e.Outcome {
		case audit.OutcomeDenied:
			denied = &page.Entries[i]
		case audit.OutcomeAllowed:
			allowed = &page.Entries[i]
		}
	}
	if denied == nil || allowed == nil {
		t.Fatalf("want a denial and a success on generation %d: %+v", target.Generation, page.Entries)
	}
	if want := "published generation " + strconv.FormatUint(report.ToGeneration, 10) + " with content from generation " + strconv.FormatUint(target.Generation, 10); allowed.Reason != want {
		t.Fatalf("success reason = %q, want %q", allowed.Reason, want)
	}
	if !strings.Contains(denied.Reason, "re-apply the removed rules") {
		t.Fatalf("denial reason = %q", denied.Reason)
	}
}
