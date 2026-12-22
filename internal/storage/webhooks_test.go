package storage

import (
	"context"
	"errors"
	"testing"
	"time"
)

func mustSubscription(t *testing.T, s *Store, id string) WebhookSubscriptionRow {
	t.Helper()
	w := WebhookSubscriptionRow{
		ID: id, URL: "https://example.com/" + id,
		EventTypes: []string{"feed.stale", "policy.published"},
		Secret:     "whs_test", CreatedBy: "agent:test",
	}
	w.CreatedAt = time.Now().UTC()
	w.UpdatedAt = w.CreatedAt
	if err := s.CreateWebhookSubscription(context.Background(), w); err != nil {
		t.Fatalf("CreateWebhookSubscription(%s): %v", id, err)
	}
	return w
}

func mustDelivery(t *testing.T, s *Store, id, subID string, at time.Time) {
	t.Helper()
	d := WebhookDeliveryRow{
		ID: id, SubscriptionID: subID, EventType: "feed.stale", EventSeq: 42,
		Payload: `{"id":"` + id + `"}`, State: WebhookPending,
		NextAttemptAt: at, CreatedAt: at,
	}
	if err := s.InsertWebhookDelivery(context.Background(), d); err != nil {
		t.Fatalf("InsertWebhookDelivery(%s): %v", id, err)
	}
}

// TestWebhookSubscriptionRoundTrip covers the subscription row's storage round trip: the event
// filter survives as it was authored, the flags survive as written, and the secret comes back on
// the signer's read. The secret's confinement to this read is an app-layer property and is
// tested there; what this proves is that storing it does not mangle it.
func TestWebhookSubscriptionRoundTrip(t *testing.T) {
	s, _ := testStore(t)
	plain := mustSubscription(t, s, "whk-1")
	got, err := s.GetWebhookSubscription(context.Background(), plain.ID)
	if err != nil {
		t.Fatalf("GetWebhookSubscription: %v", err)
	}
	if got.URL != plain.URL || got.Secret != plain.Secret || got.CreatedBy != plain.CreatedBy {
		t.Fatalf("round trip lost a field: %+v", got)
	}
	if len(got.EventTypes) != 2 || got.EventTypes[0] != "feed.stale" || got.EventTypes[1] != "policy.published" {
		t.Fatalf("event types round trip = %v, want the authored order", got.EventTypes)
	}
	if got.IncludeClientData || got.AllowPrivateAddress {
		t.Fatalf("flags round trip: include=%v allow_private=%v, want both false", got.IncludeClientData, got.AllowPrivateAddress)
	}

	flagged := WebhookSubscriptionRow{
		ID: "whk-2", URL: "https://example.com/whk-2",
		EventTypes: []string{"policy.reverted"}, Secret: "whs_test2", CreatedBy: "agent:test",
		IncludeClientData:   true,
		AllowPrivateAddress: true,
	}
	flagged.CreatedAt = time.Now().UTC()
	flagged.UpdatedAt = flagged.CreatedAt
	if err := s.CreateWebhookSubscription(context.Background(), flagged); err != nil {
		t.Fatalf("create flagged subscription: %v", err)
	}
	got, err = s.GetWebhookSubscription(context.Background(), "whk-2")
	if err != nil {
		t.Fatalf("GetWebhookSubscription flagged: %v", err)
	}
	if !got.IncludeClientData || !got.AllowPrivateAddress {
		t.Fatalf("flags round trip: include=%v allow_private=%v, want both true", got.IncludeClientData, got.AllowPrivateAddress)
	}

	if _, err := s.GetWebhookSubscription(context.Background(), "whk-nope"); !errors.Is(err, ErrNoSuchWebhook) {
		t.Fatalf("unknown id = %v, want ErrNoSuchWebhook", err)
	}
}

// TestWebhookSubscriptionListPages proves the cursor contract the app layer builds its Next
// link from: newest by (created_at, id) — the ids are picked to contradict it, so id order
// alone would list the oldest first — and a keyset cursor resumes without repeating.
func TestWebhookSubscriptionListPages(t *testing.T) {
	s, _ := testStore(t)
	for _, id := range []string{"whk-z", "whk-m", "whk-a"} {
		mustSubscription(t, s, id)
	}
	first, err := s.ListWebhookSubscriptions(context.Background(), "", 2)
	if err != nil {
		t.Fatalf("ListWebhookSubscriptions: %v", err)
	}
	if len(first) != 2 || first[0].ID != "whk-a" || first[1].ID != "whk-m" {
		t.Fatalf("first page = %v, want [whk-a whk-m] (created_at order, not id order)", ids(first))
	}
	second, err := s.ListWebhookSubscriptions(context.Background(), WebhookSubscriptionCursor(first[1]), 2)
	if err != nil {
		t.Fatalf("ListWebhookSubscriptions cursor: %v", err)
	}
	if len(second) != 1 || second[0].ID != "whk-z" {
		t.Fatalf("second page = %v, want [whk-z]", ids(second))
	}
}

// TestWebhookSubscriptionListReadsNoSecret pins the query-level guard the comments name: the
// listing's SELECT never carries the secret, so a future field added to a read view cannot
// start leaking it through the listing path — the by-id read stays the only secret-bearing
// query.
func TestWebhookSubscriptionListReadsNoSecret(t *testing.T) {
	s, _ := testStore(t)
	mustSubscription(t, s, "whk-a")
	mustSubscription(t, s, "whk-b")
	rows, err := s.ListWebhookSubscriptions(context.Background(), "", 10)
	if err != nil {
		t.Fatalf("ListWebhookSubscriptions: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("listing = %d rows, want 2", len(rows))
	}
	for _, w := range rows {
		if w.Secret != "" {
			t.Fatalf("listing carried the secret for %s", w.ID)
		}
	}
}

// TestWebhookDeliveryListPages proves the delivery listing's own cursor contract: newest by
// (created_at, id) — the ids are picked to contradict it — with the state filter and the
// keyset cursor both holding across pages.
func TestWebhookDeliveryListPages(t *testing.T) {
	s, _ := testStore(t)
	sub := mustSubscription(t, s, "whk-a")
	base := time.Now().UTC().Add(-time.Hour)
	mustDelivery(t, s, "whd-z", sub.ID, base)
	mustDelivery(t, s, "whd-m", sub.ID, base.Add(time.Minute))
	d := WebhookDeliveryRow{
		ID: "whd-a", SubscriptionID: sub.ID, EventType: "feed.stale", EventSeq: 43,
		Payload: `{"id":"whd-a"}`, State: WebhookFailed,
		NextAttemptAt: base.Add(2 * time.Minute), CreatedAt: base.Add(2 * time.Minute),
	}
	if err := s.InsertWebhookDelivery(context.Background(), d); err != nil {
		t.Fatalf("InsertWebhookDelivery(whd-a): %v", err)
	}
	first, err := s.ListWebhookDeliveries(context.Background(), sub.ID, "", "", 2)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(first) != 2 || first[0].ID != "whd-a" || first[1].ID != "whd-m" {
		t.Fatalf("first page = [%s %s], want [whd-a whd-m] (created_at order, not id order)",
			first[0].ID, first[1].ID)
	}
	second, err := s.ListWebhookDeliveries(context.Background(), sub.ID, "",
		WebhookDeliveryCursor(first[1]), 2)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries cursor: %v", err)
	}
	if len(second) != 1 || second[0].ID != "whd-z" {
		t.Fatalf("second page = %d rows, want [whd-z]", len(second))
	}
	// The state filter composes with the cursor's ordering contract.
	failed, err := s.ListWebhookDeliveries(context.Background(), sub.ID, "failed", "", 10)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries failed: %v", err)
	}
	if len(failed) != 1 || failed[0].ID != "whd-a" {
		t.Fatalf("failed filter = %d rows, want [whd-a]", len(failed))
	}
}

func ids(rows []WebhookSubscriptionRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.ID
	}
	return out
}

// TestDeleteWebhookSubscriptionCascades proves the deletion contract the service layer narrates:
// the endpoint's pending deliveries are not left as an operator's backlog.
func TestDeleteWebhookSubscriptionCascades(t *testing.T) {
	s, _ := testStore(t)
	mustSubscription(t, s, "whk-1")
	mustDelivery(t, s, "whd-1", "whk-1", time.Now().UTC().Add(-time.Minute))
	mustDelivery(t, s, "whd-2", "whk-1", time.Now().UTC())

	// Another subscription's delivery must survive: the cascade is scoped to the deleted id.
	mustSubscription(t, s, "whk-2")
	mustDelivery(t, s, "whd-3", "whk-2", time.Now().UTC())

	existed, err := s.DeleteWebhookSubscription(context.Background(), "whk-1")
	if err != nil || !existed {
		t.Fatalf("DeleteWebhookSubscription = %v, %v; want true, nil", existed, err)
	}
	if again, err := s.DeleteWebhookSubscription(context.Background(), "whk-1"); err != nil || again {
		t.Fatalf("second delete = %v, %v; want false, nil", again, err)
	}
	left, err := s.ListWebhookDeliveries(context.Background(), "whk-1", "", "", 10)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(left) != 0 {
		t.Fatalf("deleted subscription left %d deliveries", len(left))
	}
	other, err := s.ListWebhookDeliveries(context.Background(), "whk-2", "", "", 10)
	if err != nil || len(other) != 1 {
		t.Fatalf("other subscription's deliveries = %d (err %v), want 1", len(other), err)
	}
}

// TestListDueWebhookDeliveries proves the dispatcher's read: pending rows due now, oldest
// first, and neither future rows nor finished rows in the batch.
func TestListDueWebhookDeliveries(t *testing.T) {
	s, clk := testStore(t)
	now := clk.Now()
	mustSubscription(t, s, "whk-1")
	mustDelivery(t, s, "whd-old", "whk-1", now.Add(-2*time.Hour))
	mustDelivery(t, s, "whd-newer", "whk-1", now.Add(-1*time.Hour))
	mustDelivery(t, s, "whd-future", "whk-1", now.Add(time.Hour))
	mustDelivery(t, s, "whd-done", "whk-1", now.Add(-3*time.Hour))
	if err := s.CompleteWebhookDelivery(context.Background(), "whd-done", WebhookDeliveryUpdate{State: WebhookDelivered, Attempts: 1, LastStatus: 200, NextAttemptAt: now, DeliveredAt: &now}); err != nil {
		t.Fatalf("complete delivered: %v", err)
	}

	due, err := s.ListDueWebhookDeliveries(context.Background(), now, 10)
	if err != nil {
		t.Fatalf("ListDueWebhookDeliveries: %v", err)
	}
	if len(due) != 2 || due[0].ID != "whd-old" || due[1].ID != "whd-newer" {
		t.Fatalf("due = %v, want [whd-old whd-newer] in that order", deliveryIDs(due))
	}
}

func deliveryIDs(rows []WebhookDeliveryRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.ID
	}
	return out
}

// TestCompleteWebhookDeliveryTransitions proves the three outcomes an attempt can record, and
// that a delivery id that names no row is an error rather than a silent success.
func TestCompleteWebhookDeliveryTransitions(t *testing.T) {
	s, clk := testStore(t)
	now := clk.Now()
	mustSubscription(t, s, "whk-1")
	mustDelivery(t, s, "whd-1", "whk-1", now)

	next := now.Add(30 * time.Second)
	if err := s.CompleteWebhookDelivery(context.Background(), "whd-1", WebhookDeliveryUpdate{State: WebhookPending, Attempts: 1,
		LastStatus: 500, LastError: "endpoint answered 500", NextAttemptAt: next}); err != nil {
		t.Fatalf("record retry: %v", err)
	}
	rows, err := s.ListWebhookDeliveries(context.Background(), "whk-1", WebhookPending, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("pending after retry = %d (err %v), want 1", len(rows), err)
	}
	if rows[0].Attempts != 1 || rows[0].LastStatus != 500 || rows[0].LastError != "endpoint answered 500" {
		t.Fatalf("retry state = %+v", rows[0])
	}
	if !rows[0].NextAttemptAt.Equal(next) {
		t.Fatalf("next attempt = %v, want %v", rows[0].NextAttemptAt, next)
	}

	delivered := now.Add(time.Minute)
	if err := s.CompleteWebhookDelivery(context.Background(), "whd-1", WebhookDeliveryUpdate{State: WebhookDelivered, Attempts: 2, LastStatus: 200, NextAttemptAt: delivered, DeliveredAt: &delivered}); err != nil {
		t.Fatalf("record delivery: %v", err)
	}
	rows, err = s.ListWebhookDeliveries(context.Background(), "whk-1", WebhookDelivered, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("delivered = %d (err %v), want 1", len(rows), err)
	}
	if rows[0].DeliveredAt == nil || !rows[0].DeliveredAt.Equal(delivered) {
		t.Fatalf("delivered_at = %v, want %v", rows[0].DeliveredAt, delivered)
	}

	if err := s.CompleteWebhookDelivery(context.Background(), "whd-nope", WebhookDeliveryUpdate{State: WebhookFailed, Attempts: 1, NextAttemptAt: now}); !errors.Is(err, ErrNoSuchWebhookDelivery) {
		t.Fatalf("unknown delivery = %v, want ErrNoSuchWebhookDelivery", err)
	}
}

// TestPruneWebhookDeliveries proves the table's bound: finished rows older than the cutoff are
// removed beyond the keep window, the newest finished rows are kept for the failure surface,
// and pending rows are never pruned because an undelivered event is a promise, not history.
func TestPruneWebhookDeliveries(t *testing.T) {
	s, clk := testStore(t)
	now := clk.Now()
	mustSubscription(t, s, "whk-1")
	for i, age := range []time.Duration{10 * time.Hour, 9 * time.Hour, 8 * time.Hour, 1 * time.Hour} {
		id := string(rune('a' + i)) // whd-a..whd-d
		mustDelivery(t, s, "whd-"+id, "whk-1", now.Add(-age))
	}
	// Three finish old, one finishes young; one stays pending forever-old.
	for _, id := range []string{"whd-a", "whd-b", "whd-c", "whd-d"} {
		if err := s.CompleteWebhookDelivery(context.Background(), id, WebhookDeliveryUpdate{State: WebhookFailed, Attempts: 6, LastError: "budget spent", NextAttemptAt: now}); err != nil {
			t.Fatalf("fail %s: %v", id, err)
		}
	}
	mustDelivery(t, s, "whd-e", "whk-1", now.Add(-20*time.Hour))

	removed, err := s.PruneWebhookDeliveries(context.Background(), now.Add(-7*time.Hour), 2)
	if err != nil {
		t.Fatalf("PruneWebhookDeliveries: %v", err)
	}
	// whd-a (10h) and whd-b (9h) are past the cutoff and outside the newest-2 finished
	// window (whd-c, whd-d); both go. The young finished rows and the pending row stay.
	if removed != 2 {
		t.Fatalf("removed = %d, want 2 (whd-a and whd-b: past the cutoff, outside the keep window)", removed)
	}
	rows, err := s.ListWebhookDeliveries(context.Background(), "whk-1", "", "", 10)
	if err != nil {
		t.Fatalf("ListWebhookDeliveries: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows after prune = %d, want 3 (2 kept finished, 1 pending)", len(rows))
	}
	for _, r := range rows {
		if r.ID == "whd-a" || r.ID == "whd-b" {
			t.Fatalf("%s survived the prune", r.ID)
		}
		if r.ID == "whd-e" && r.State != WebhookPending {
			t.Fatalf("pending row was finished by the prune")
		}
	}
}
