package app_test

// audit.list is the read that answers "who did what, and when". The tests hold it to the two
// properties a filtered chain page must have: every filter the route accepts actually narrows
// the answer - actor, action, object, outcome and the time window, not just the three the old
// service checked by hand - and a match is reachable however deep in the chain it sits, because
// the old service filtered a fixed fetch window in memory.

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

// seedAudit appends one entry, through the same append the services use, so the chain
// underneath stays real. n keeps the id unique when a test seeds many entries that differ in
// nothing the id was built from.
func seedAudit(t *testing.T, h *harness, e audit.Entry, n int) {
	t.Helper()
	e.ID = "aud-" + e.ActorID + "-" + e.Action + "-" + e.ObjectID
	if n > 0 {
		e.ID += "-" + string(rune('a'+n%26)) + string(rune('a'+n/26%26))
	}
	e.ActorKind, e.Transport = "token", "test"
	if _, err := h.store.AppendAudit(context.Background(), e); err != nil {
		t.Fatalf("append audit: %v", err)
	}
}

func auditIDs(t *testing.T, page audit.Page) []string {
	t.Helper()
	out := make([]string, 0, len(page.Entries))
	for _, e := range page.Entries {
		out = append(out, e.ObjectID)
	}
	return out
}

// TestAuditListAppliesEveryFilterItAccepts is the acceptance the route's parameter list
// promises: each filter returns exactly the entries it names - including object_type and
// object_id, which the Filter struct has carried since the beginning and the old service
// never read - the window bounds keep both ends' outsiders out, and a filter that matches
// nothing returns an empty page, not everyone's chain. The harness bootstraps one token, so
// entries the bootstrap wrote count as real chain content: a filter that admits them must
// return them, which is the membership half of each assertion.
func TestAuditListAppliesEveryFilterItAccepts(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/audit")
	now := time.Now().UTC()
	seedAudit(t, h, audit.Entry{At: now.Add(-10 * time.Minute), ActorID: "responder", Action: "policy.create_temporary",
		ObjectType: "policy", ObjectID: "p-old", Outcome: "allowed"}, 0)
	seedAudit(t, h, audit.Entry{At: now.Add(-5 * time.Minute), ActorID: "admin", Action: "policy.create",
		ObjectType: "policy", ObjectID: "p-new", Outcome: "allowed"}, 0)
	seedAudit(t, h, audit.Entry{At: now.Add(-1 * time.Minute), ActorID: "admin", Action: "policy.update",
		ObjectType: "policy", ObjectID: "p-new", Outcome: "denied"}, 0)
	seedAudit(t, h, audit.Entry{At: now.Add(-1 * time.Minute), ActorID: "admin", Action: "token.issue",
		ObjectType: "token", ObjectID: "t-1", Outcome: "allowed"}, 0)

	list := func(f audit.Filter) audit.Page {
		t.Helper()
		page, err := h.services.Audit.ListAudit(ctx, f)
		if err != nil {
			t.Fatalf("list %+v: %v", f, err)
		}
		return page
	}
	// mustHave pins membership without pinning the bootstrap's contribution.
	mustHave := func(page audit.Page, want ...string) {
		t.Helper()
		ids := auditIDs(t, page)
		for _, w := range want {
			if !slices.Contains(ids, w) {
				t.Fatalf("entries = %v, want %q among them", ids, w)
			}
		}
	}

	responder := list(audit.Filter{ActorID: "responder"})
	mustHave(responder, "p-old")
	for _, e := range responder.Entries {
		if e.ActorID != "responder" {
			t.Fatalf("actor_id=responder returned %s's entry", e.ActorID)
		}
	}
	updated := list(audit.Filter{Action: "policy.update"})
	mustHave(updated, "p-new")
	for _, e := range updated.Entries {
		if e.Action != "policy.update" {
			t.Fatalf("action=policy.update returned %q", e.Action)
		}
	}
	tokens := list(audit.Filter{ObjectType: "token"})
	mustHave(tokens, "t-1")
	for _, e := range tokens.Entries {
		if e.ObjectType != "token" {
			t.Fatalf("object_type=token returned %q", e.ObjectType)
		}
	}
	old := list(audit.Filter{ObjectID: "p-old"})
	mustHave(old, "p-old")
	for _, e := range old.Entries {
		if e.ObjectID != "p-old" {
			t.Fatalf("object_id=p-old returned %q", e.ObjectID)
		}
	}
	denied := list(audit.Filter{Outcome: "denied"})
	if ids := auditIDs(t, denied); len(ids) != 1 || ids[0] != "p-new" {
		t.Fatalf("outcome=denied = %v, want [p-new]: the bootstrap writes no denials", ids)
	}
	since := list(audit.Filter{From: now.Add(-6 * time.Minute)})
	mustHave(since, "t-1", "p-new")
	for _, e := range since.Entries {
		if e.At.Before(now.Add(-6 * time.Minute)) {
			t.Fatalf("from filter returned an entry older than the bound: %s", e.ObjectID)
		}
	}
	until := list(audit.Filter{To: now.Add(-6 * time.Minute)})
	if ids := auditIDs(t, until); len(ids) != 1 || ids[0] != "p-old" {
		t.Fatalf("to filter = %v, want [p-old]: every later entry is outside the window", ids)
	}
	adminDenied := list(audit.Filter{ActorID: "admin", Outcome: "denied"})
	if ids := auditIDs(t, adminDenied); len(ids) != 1 || ids[0] != "p-new" {
		t.Fatalf("actor_id=admin&outcome=denied = %v, want [p-new]", ids)
	}
	empty := list(audit.Filter{ActorID: "nobody"})
	if len(empty.Entries) != 0 {
		t.Fatalf("actor_id=nobody = %d entries, want 0", len(empty.Entries))
	}
	if empty.Entries == nil {
		t.Fatal("an empty page is an empty list, not a missing one")
	}
}

// TestAuditListReachesAMatchBeyondTheFirstFetchWindow pins the fix itself: the only denied
// entry in the chain is the oldest one, a dozen allowed entries deep beyond the window the
// service fetched, and the outcome filter still returns it.
func TestAuditListReachesAMatchBeyondTheFirstFetchWindow(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/audit")
	now := time.Now().UTC()
	seedAudit(t, h, audit.Entry{At: now.Add(-time.Hour), ActorID: "admin", Action: "policy.create",
		ObjectType: "policy", ObjectID: "p-refused", Outcome: "denied"}, 0)
	for i := 1; i <= 12; i++ {
		seedAudit(t, h, audit.Entry{At: now.Add(-time.Minute), ActorID: "admin", Action: "token.issue",
			ObjectType: "token", ObjectID: "t-many", Outcome: "allowed"}, i)
	}
	page, err := h.services.Audit.ListAudit(ctx, audit.Filter{Outcome: "denied", Limit: 10})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if ids := auditIDs(t, page); len(ids) != 1 || ids[0] != "p-refused" {
		t.Fatalf("outcome=denied = %v, want [p-refused]: the oldest denial is still in the chain", ids)
	}
	if page.Next != "" {
		t.Fatalf("a single match has no next page, got %q", page.Next)
	}
}

// TestAuditListPagesAFilteredListingExactly walks a filtered chain to its end through the
// cursor: every page holds only matching entries, seqs descend without repeating, and the
// last page carries no cursor.
func TestAuditListPagesAFilteredListingExactly(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/audit")
	now := time.Now().UTC()
	for i := 1; i <= 20; i++ {
		seedAudit(t, h, audit.Entry{At: now.Add(-time.Minute), ActorID: "responder", Action: "policy.create_temporary",
			ObjectType: "policy", ObjectID: "p-fast", Outcome: "allowed"}, i)
		seedAudit(t, h, audit.Entry{At: now.Add(-time.Minute), ActorID: "admin", Action: "token.issue",
			ObjectType: "token", ObjectID: "t-many", Outcome: "allowed"}, i+100)
	}
	seen := map[int64]bool{}
	last := int64(1 << 62)
	cursor := ""
	pages := 0
	for {
		page, err := h.services.Audit.ListAudit(ctx, audit.Filter{ActorID: "responder", Cursor: cursor, Limit: 6})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(page.Entries) == 0 {
			break
		}
		pages++
		for _, e := range page.Entries {
			if e.ActorID != "responder" {
				t.Fatalf("actor_id=responder returned %s's entry", e.ActorID)
			}
			if seen[e.Seq] {
				t.Fatalf("entry %d returned twice", e.Seq)
			}
			if e.Seq >= last {
				t.Fatalf("entry %d does not descend after %d", e.Seq, last)
			}
			seen[e.Seq] = true
			last = e.Seq
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	if len(seen) != 20 {
		t.Fatalf("walked %d responder entries over %d pages, want 20", len(seen), pages)
	}
}
