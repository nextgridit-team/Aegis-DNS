package app_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/expirysweep"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// sweepClock is a clock the test moves by hand: the sweep and the store read the same one, so
// "the deadline passed" means the same thing to both.
type sweepClock struct{ at time.Time }

func (c *sweepClock) Now() time.Time          { return c.at }
func (c *sweepClock) advance(d time.Duration) { c.at = c.at.Add(d) }

// answerAction loads the published generation the way the resolver does and reports the action
// the data plane would take for the temporary policy's name.
func answerAction(t *testing.T, dir string, qname string) policy.Action {
	t.Helper()
	loader, err := dns.NewLoader(dir, 8, 256<<20, "0.1.0")
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	loader.PollOnce(context.Background())
	set := loader.Current()
	if set == nil {
		t.Fatal("no snapshot loaded")
	}
	return policy.Evaluate(set, policy.MatchInput{QName: qname, QType: 1, QClass: 1}).Action
}

// failedAnnouncementStore is the announcement-marker write failing while everything else on the
// store still works: the shape that showed the tick returning before it requested the
// republication. The marker is bookkeeping; the publication is the enforcement act.
type failedAnnouncementStore struct {
	*storage.Store
	err error
}

func (f failedAnnouncementStore) MarkExpiredAnnounced(context.Context, string, time.Time) (bool, error) {
	return false, f.err
}

// TestFailedAnnouncementMarkerStillPublishes is the ordering under a failed marker write. The
// sweep stamps the announcement after publishing the event and before asking for the
// republication, so the naive error path returns on a column write failure and never makes the
// request: an expired policy keeps blocking because a log-adjacent write failed, which is the one
// direction the expiry rule refuses. The republication must be attempted whatever the marker did, the row
// must be notified when it succeeds, and the failure must still be reported.
func TestFailedAnnouncementMarkerStillPublishes(t *testing.T) {
	clock := &sweepClock{at: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	h := newHarnessAt(t, clock.Now)
	ctx := context.Background()

	expires := clock.Now().Add(10 * time.Minute)
	if _, err := h.store.CreatePolicy(ctx, storage.PolicyRow{
		ID: "pol-mark", Name: "incident block", Mode: "enforce", Priority: 100, State: "active",
		Version:     1,
		RulesJSON:   `[{"pattern":"marker.example.com","match":"exact","action":"nxdomain"}]`,
		CreatedAt:   clock.Now(),
		UpdatedAt:   clock.Now(),
		ExpiresAt:   &expires,
		IncidentID:  "inc-1",
		Enforcement: "accepted",
		CreatedBy:   "agent-1",
	}); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if _, err := h.compiler.Compile(ctx); err != nil {
		t.Fatalf("first compile: %v", err)
	}
	if got := answerAction(t, h.dir, "marker.example.com"); got != policy.ActionNXDomain {
		t.Fatalf("before the deadline the answer is %s, want nxdomain", got)
	}

	clock.advance(11 * time.Minute)
	bus := events.NewBus(64)
	defer bus.Close()
	sw := &expirysweep.Sweeper{
		Store: failedAnnouncementStore{Store: h.store, err: errors.New("database or disk is full")},
		Bus:   bus,
		Republisher: app.NewRepublisher(app.Deps{
			Publisher: h.compiler, Audit: h.store, Now: clock.Now,
		}),
		Now: clock.Now,
	}

	_, tickErr := sw.Tick(ctx)
	served := answerAction(t, h.dir, "marker.example.com")
	if served != policy.ActionAllow {
		t.Fatalf("the expired policy is still enforced (%s) after the announcement marker write "+
			"failed: the republication is the enforcement act and must not wait on a bookkeeping "+
			"column -- tick error %v", served, tickErr)
	}
	if tickErr == nil {
		t.Fatal("the marker write failed and the tick reported success: the lost stamp is invisible")
	}
	if !strings.Contains(tickErr.Error(), "announcement marker") || !strings.Contains(tickErr.Error(), "pol-mark") {
		t.Fatalf("tick error = %v, want it to name the announcement marker and the policy", tickErr)
	}

	// The publication succeeded, so the transition is complete: the row is notified and no
	// longer due. The announcement stamp is the one thing that was lost, and its row is the
	// honest record of that (announced NULL, notified set) rather than a row that will repeat
	// the event on a tick it is already past.
	due, err := h.store.ExpiredPolicies(ctx, clock.Now())
	if err != nil {
		t.Fatalf("ExpiredPolicies: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("rows still due = %+v, want none: the publication landed, so the transition is "+
			"complete even though the announcement stamp did not", due)
	}
	if n := len(expiredEventsIn(t, bus)); n != 1 {
		t.Fatalf("policy.expired published %d times, want 1", n)
	}
}

// expiredEventsIn counts the policy.expired events a bus has seen.
func expiredEventsIn(t *testing.T, bus *events.Bus) []events.Event {
	t.Helper()
	got, _ := bus.Since(0)
	var out []events.Event
	for _, ev := range got {
		if ev.Type == events.TypePolicyExpired {
			out = append(out, ev)
		}
	}
	return out
}

// TestRefusedCompileIsNotAPublication is the refusal rule arriving at the sweep. A compile can
// end three ways -- published, unchanged, or REFUSED -- and a refusal is not a publication: the
// candidate was built and the compiler declined to write it, so the data plane still serves the
// old set.
//
// The case is not exotic. The refusal exists for an empty candidate with a feed that has never
// said anything, and an operator's last incident block expiring is exactly how the policy set
// goes empty on a deployment that also carries a feed whose first sync is still pending. If the
// sweep reads that refusal as success it stamps expired_notified_at, stops retrying, and the
// expired rule keeps blocking forever.
func TestRefusedCompileIsNotAPublication(t *testing.T) {
	clock := &sweepClock{at: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	h := newHarnessAt(t, clock.Now)
	ctx := context.Background()

	// A registered feed that has never synced: it has said nothing at all, which is what makes
	// an empty candidate a refusal rather than a stated emptiness.
	feed, err := h.store.CreateFeed(ctx, storage.NewFeed{
		Name: "never", Format: storage.FormatHosts, URL: "https://feeds.example/never.txt",
		License: storage.LicenseOperatorSupplied, TermsURL: "https://example.com/terms",
		AckBy: "test", Class: "ads", RefreshEvery: time.Hour,
	})
	if err != nil {
		t.Fatalf("create feed: %v", err)
	}

	expires := clock.Now().Add(10 * time.Minute)
	if _, err := h.store.CreatePolicy(ctx, storage.PolicyRow{
		ID: "pol-only", Name: "incident block", Mode: "enforce", Priority: 100, State: "active",
		Version:     1,
		RulesJSON:   `[{"pattern":"tmpexp.example.com","match":"exact","action":"nxdomain"}]`,
		CreatedAt:   clock.Now(),
		UpdatedAt:   clock.Now(),
		ExpiresAt:   &expires,
		IncidentID:  "inc-1",
		Enforcement: "accepted",
		CreatedBy:   "agent-1",
	}); err != nil {
		t.Fatalf("create policy: %v", err)
	}

	// The live set holds exactly one rule, and it is the temporary one.
	first, err := h.compiler.Compile(ctx)
	if err != nil {
		t.Fatalf("first compile: %v", err)
	}
	if first.Rules != 1 {
		t.Fatalf("first compile published %d rules, want 1", first.Rules)
	}
	if got := answerAction(t, h.dir, "tmpexp.example.com"); got != policy.ActionNXDomain {
		t.Fatalf("before the deadline the answer is %s, want nxdomain", got)
	}

	clock.advance(11 * time.Minute)
	bus := events.NewBus(64)
	defer bus.Close()
	sw := &expirysweep.Sweeper{
		Store:       h.store,
		Bus:         bus,
		Republisher: app.NewRepublisher(app.Deps{Publisher: h.compiler, Audit: h.store, Now: clock.Now}),
		Now:         clock.Now,
	}

	announced, tickErr := sw.Tick(ctx)
	served := answerAction(t, h.dir, "tmpexp.example.com")
	due, err := h.store.ExpiredPolicies(ctx, clock.Now())
	if err != nil {
		t.Fatalf("ExpiredPolicies: %v", err)
	}

	// A refused compile is a publication failure, and the sweep's failure direction is the
	// whole fix: the row stays unstamped so the next tick retries, the policy keeps enforcing
	// in the meantime, and the refusal is surfaced with the compiler's own reason.
	if tickErr == nil {
		t.Fatalf("the compile was REFUSED (candidate empty, a feed has never synced) yet the tick "+
			"reported success: announced=%v, action=%s, rows still due=%d -- the marker was stamped, "+
			"so the expired policy is served forever and nothing will ever publish it away",
			announced, served, len(due))
	}
	if !errors.Is(tickErr, ingest.ErrRefused) {
		t.Fatalf("tick error = %v, want it to be a refused publication", tickErr)
	}
	if !strings.Contains(tickErr.Error(), "never") {
		t.Fatalf("the surfaced failure does not name the silent feed: %v", tickErr)
	}
	if len(announced) != 0 {
		t.Fatalf("announced %v on a failed publication: a stamp must record an expiry the resolver heard", announced)
	}
	if len(due) != 1 || due[0].ID != "pol-only" {
		t.Fatalf("rows still due = %+v, want [pol-only]: the next tick must retry the transition", due)
	}
	if served != policy.ActionNXDomain {
		t.Fatalf("the expired policy stopped enforcing (%s) after a failed publication: it blocks "+
			"until the transition completes", served)
	}

	// The retry is real, not a one-shot: a second tick attempts the publication again and fails
	// the same way, leaving the row where it was.
	if _, secondErr := sw.Tick(ctx); !errors.Is(secondErr, ingest.ErrRefused) {
		t.Fatalf("second tick error = %v, want the same refusal: nothing retries the expiry if the "+
			"tick gives up", secondErr)
	}

	// And the refusal clears the way the rule says it does: once the silent feed states, positively,
	// that its list is empty, the very next tick publishes and the expiry lands.
	if _, err := h.store.ApplySync(ctx, feed.ID, storage.SyncInput{Digest: "sha256:empty-1"}); err != nil {
		t.Fatalf("ApplySync: %v", err)
	}
	announced, err = sw.Tick(ctx)
	if err != nil {
		t.Fatalf("tick after the feed stated emptiness: %v", err)
	}
	if len(announced) != 1 || announced[0] != "pol-only" {
		t.Fatalf("announced %v, want [pol-only] once the publication succeeds", announced)
	}
	if got := answerAction(t, h.dir, "tmpexp.example.com"); got != policy.ActionAllow {
		t.Fatalf("after the successful retry the answer is %s, want allow", got)
	}
	if due, err := h.store.ExpiredPolicies(ctx, clock.Now()); err != nil || len(due) != 0 {
		t.Fatalf("rows still due = %+v (err %v), want none: the transition is complete", due, err)
	}

	// The publication the expiry produced is in the audit chain, under a system principal and
	// naming the generation: "who removed this block" is a question GET /api/v1/audit has to
	// answer for an expiry, not only for a revocation.
	latest, err := h.compiler.LatestGeneration(ctx)
	if err != nil {
		t.Fatalf("LatestGeneration: %v", err)
	}
	entries, err := h.store.ListAudit(ctx, storage.AuditListFilter{}, 50)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	var found bool
	for _, e := range entries {
		if e.Action != "generation.publish" {
			continue
		}
		found = true
		if e.ActorKind != "system" {
			t.Fatalf("the expiry publication is audited as actor_kind=%q, want system: the sweep has "+
				"no principal and must not borrow one", e.ActorKind)
		}
		if e.ObjectType != "generation" || e.ObjectID != strconv.FormatUint(latest.Generation, 10) {
			t.Fatalf("audit entry names %s/%s, want generation/%d: the row has to say which "+
				"generation removed the block", e.ObjectType, e.ObjectID, latest.Generation)
		}
	}
	if !found {
		t.Fatalf("no generation.publish audit entry after the expiry-driven publication (%d entries): "+
			"the audit log cannot answer who removed the block", len(entries))
	}
}
