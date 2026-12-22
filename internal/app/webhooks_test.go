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

// TestWebhookSurfaceIsAdminScoped proves the scope claim for the whole surface: a read-scoped
// principal is refused on every method, and the refusal is audited with the operation named.
func TestWebhookSurfaceIsAdminScoped(t *testing.T) {
	h := newHarness(t)
	reader := h.tokenFor(t) // read scope only
	ctx := h.ctx(reader, "GET /api/v1/webhooks")

	if _, err := h.services.Webhooks.ListWebhooks(ctx, app.WebhookFilter{}); app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("list with read token: %v, want forbidden", err)
	}
	if _, err := h.services.Webhooks.GetWebhook(ctx, "whk-x"); app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("get with read token: %v, want forbidden", err)
	}
	if _, err := h.services.Webhooks.CreateWebhook(ctx, app.WebhookSpec{URL: "https://example.com/x", EventTypes: []string{events.TypeFeedStale}}); app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("create with read token: %v, want forbidden", err)
	}
	if err := h.services.Webhooks.DeleteWebhook(ctx, "whk-x"); app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("delete with read token: %v, want forbidden", err)
	}
	if _, err := h.services.Webhooks.ListWebhookDeliveries(ctx, "whk-x", app.WebhookDeliveryFilter{}); app.CodeOf(err) != app.CodeForbidden {
		t.Fatalf("deliveries with read token: %v, want forbidden", err)
	}

	// The refusals are audited, each naming the action it refused.
	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Outcome: audit.OutcomeDenied})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	actions := map[string]bool{}
	for _, e := range page.Entries {
		if e.TokenID == reader.TokenID {
			actions[e.Action] = true
		}
	}
	for _, want := range []string{"webhook.list", "webhook.get", "webhook.create", "webhook.delete", "webhook.deliveries"} {
		if !actions[want] {
			t.Fatalf("audit does not record a denied %s (actions seen: %v)", want, actions)
		}
	}
}

// TestCreateWebhookRefusesWhatDeliveriesWouldRefuse proves the authoring-time validation: a
// private target, a bogus scheme, embedded credentials and an unknown event type are all
// refused while the operator is still looking at the request, and the private-address
// exception is the one that lets a loopback target through.
func TestCreateWebhookRefusesWhatDeliveriesWouldRefuse(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/webhooks")

	cases := []struct {
		name string
		spec app.WebhookSpec
		want string
	}{
		{"private v4", app.WebhookSpec{URL: "https://10.0.0.5/hook", EventTypes: []string{events.TypeFeedStale}}, "private range"},
		{"loopback v6", app.WebhookSpec{URL: "https://[::1]/hook", EventTypes: []string{events.TypeFeedStale}}, "loopback"},
		{"metadata", app.WebhookSpec{URL: "http://169.254.169.254/latest", EventTypes: []string{events.TypeFeedStale}}, "link-local"},
		{"bad scheme", app.WebhookSpec{URL: "ftp://example.com/hook", EventTypes: []string{events.TypeFeedStale}}, "scheme"},
		{"userinfo", app.WebhookSpec{URL: "https://user:pass@example.com/hook", EventTypes: []string{events.TypeFeedStale}}, "userinfo"},
		{"no filter", app.WebhookSpec{URL: "https://example.com/hook"}, "at least one event type"},
		{"unknown type", app.WebhookSpec{URL: "https://example.com/hook", EventTypes: []string{"not.an.event"}}, "unknown event type"},
		{"empty url", app.WebhookSpec{EventTypes: []string{events.TypeFeedStale}}, "must name the endpoint"},
	}
	for _, tc := range cases {
		_, err := h.services.Webhooks.CreateWebhook(ctx, tc.spec)
		if err == nil {
			t.Errorf("%s: accepted %+v", tc.name, tc.spec)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not name %q", tc.name, err, tc.want)
		}
	}

	// The exception is per subscription: recorded on the row, visible in the read.
	created, err := h.services.Webhooks.CreateWebhook(ctx, app.WebhookSpec{
		URL: "http://127.0.0.1:9990/hook", EventTypes: []string{events.TypeFeedStale}, AllowPrivateAddress: true,
	})
	if err != nil {
		t.Fatalf("create with the private-address exception: %v", err)
	}
	got, err := h.services.Webhooks.GetWebhook(ctx, created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !got.AllowPrivateAddress {
		t.Fatal("the exception did not survive to the read view")
	}
}

// TestWebhookSecretCrossesTheWireExactlyOnce pins the secret's containment: the create
// response carries it; no later read does, and neither does the audit trail the create
// writes. An operator who loses the secret re-registers; nothing can retrieve it.
func TestWebhookSecretCrossesTheWireExactlyOnce(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/webhooks")

	created, err := h.services.Webhooks.CreateWebhook(ctx, app.WebhookSpec{
		URL: "https://example.com/hook", EventTypes: []string{events.TypeFeedStale},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Secret == "" {
		t.Fatal("create response carries no secret")
	}

	got, err := h.services.Webhooks.GetWebhook(ctx, created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	listed, err := h.services.Webhooks.ListWebhooks(ctx, app.WebhookFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var leaked []string
	if containsSecret(got, created.Secret) {
		leaked = append(leaked, "get")
	}
	for _, w := range listed.Webhooks {
		if containsSecret(w, created.Secret) {
			leaked = append(leaked, "list")
		}
	}
	if len(leaked) > 0 {
		t.Fatalf("the secret leaked through: %v", leaked)
	}

	// The audit entry records the endpoint and its filters, never the secret.
	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Outcome: audit.OutcomeAllowed, Action: "webhook.create"})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(page.Entries) != 1 {
		t.Fatalf("create entries = %d, want 1", len(page.Entries))
	}
	e := page.Entries[0]
	if strings.Contains(e.Reason, created.Secret) || strings.Contains(string(e.After), created.Secret) {
		t.Fatal("the audit trail contains the signing secret")
	}
	if !strings.Contains(e.Reason, "https://example.com/hook") {
		t.Fatalf("create audit reason = %q, want the endpoint url", e.Reason)
	}
}

func containsSecret(v any, secret string) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	return strings.Contains(string(b), secret)
}

// TestWebhookLifecycleAndDeliverySurface proves the round trip an operator drives: create,
// read the empty delivery surface, delete, and the not-found shapes both sides report.
func TestWebhookLifecycleAndDeliverySurface(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "POST /api/v1/webhooks")

	created, err := h.services.Webhooks.CreateWebhook(ctx, app.WebhookSpec{
		URL: "https://example.com/hook", EventTypes: []string{events.TypeFeedStale, events.TypePolicyPublished},
		IncludeClientData: true,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(created.EventTypes) != 2 || !created.IncludeClientData {
		t.Fatalf("create response lost authoring fields: %+v", created)
	}

	dpage, err := h.services.Webhooks.ListWebhookDeliveries(ctx, created.ID, app.WebhookDeliveryFilter{})
	if err != nil {
		t.Fatalf("deliveries: %v", err)
	}
	if len(dpage.Deliveries) != 0 {
		t.Fatalf("fresh subscription has %d deliveries", len(dpage.Deliveries))
	}

	if _, err := h.services.Webhooks.GetWebhook(ctx, "whk-nope"); app.CodeOf(err) != app.CodeNotFound {
		t.Fatalf("get unknown: %v, want not found", err)
	}
	if _, err := h.services.Webhooks.ListWebhookDeliveries(ctx, "whk-nope", app.WebhookDeliveryFilter{}); app.CodeOf(err) != app.CodeNotFound {
		t.Fatalf("deliveries of unknown: %v, want not found", err)
	}
	if _, err := h.services.Webhooks.ListWebhookDeliveries(ctx, created.ID, app.WebhookDeliveryFilter{State: "bogus"}); app.CodeOf(err) != app.CodeInvalidArgument {
		t.Fatalf("bogus state filter: %v, want invalid", err)
	}

	if err := h.services.Webhooks.DeleteWebhook(ctx, created.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := h.services.Webhooks.GetWebhook(ctx, created.ID); app.CodeOf(err) != app.CodeNotFound {
		t.Fatalf("get after delete: %v, want not found", err)
	}
	// Deleting a missing row is not-found and audited as a denial, not an error.
	if err := h.services.Webhooks.DeleteWebhook(ctx, created.ID); app.CodeOf(err) != app.CodeNotFound {
		t.Fatalf("second delete: %v, want not found", err)
	}
	page, err := h.services.Audit.ListAudit(h.ctx(h.admin, "GET /api/v1/audit"), audit.Filter{Outcome: audit.OutcomeDenied, Action: "webhook.delete"})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for _, e := range page.Entries {
		if e.TokenID == h.admin.TokenID && e.ObjectID == created.ID {
			return // the denial is recorded
		}
	}
	t.Fatal("the not-found delete was not audited as a denial")
}

// TestWebhookListingsPageByRecency proves the Next link the service hands out is a cursor the
// same service consumes: following it yields the remaining rows, newest first, on both
// listings — subscriptions and deliveries.
func TestWebhookListingsPageByRecency(t *testing.T) {
	h := newHarness(t)
	ctx := h.ctx(h.admin, "GET /api/v1/webhooks")

	var created []string
	for i := 0; i < 3; i++ {
		w, err := h.services.Webhooks.CreateWebhook(ctx, app.WebhookSpec{
			URL: "https://example.com/hook", EventTypes: []string{events.TypeFeedStale},
		})
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
		created = append(created, w.ID)
	}
	first, err := h.services.Webhooks.ListWebhooks(ctx, app.WebhookFilter{Limit: 2})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(first.Webhooks) != 2 || first.Webhooks[0].ID != created[2] || first.Webhooks[1].ID != created[1] {
		t.Fatalf("first page = %v, want newest two of %v newest first", webhookIDs(first.Webhooks), created)
	}
	if first.Next == "" {
		t.Fatal("first page set no Next cursor")
	}
	second, err := h.services.Webhooks.ListWebhooks(ctx, app.WebhookFilter{Cursor: first.Next, Limit: 2})
	if err != nil {
		t.Fatalf("list from cursor: %v", err)
	}
	if len(second.Webhooks) != 1 || second.Webhooks[0].ID != created[0] {
		t.Fatalf("second page = %v, want the oldest alone", webhookIDs(second.Webhooks))
	}
	if second.Next != "" {
		t.Fatalf("second page set Next = %q, want none", second.Next)
	}

	base := time.Now().UTC().Add(-time.Hour)
	for i, id := range []string{"whd-z", "whd-m", "whd-a"} {
		at := base.Add(time.Duration(i) * time.Minute)
		if err := h.store.InsertWebhookDelivery(ctx, storage.WebhookDeliveryRow{
			ID: id, SubscriptionID: created[0], EventType: events.TypeFeedStale, EventSeq: uint64(i),
			Payload: `{"id":"` + id + `"}`, State: storage.WebhookPending,
			NextAttemptAt: at, CreatedAt: at,
		}); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	dfirst, err := h.services.Webhooks.ListWebhookDeliveries(ctx, created[0], app.WebhookDeliveryFilter{Limit: 2})
	if err != nil {
		t.Fatalf("deliveries: %v", err)
	}
	if len(dfirst.Deliveries) != 2 || dfirst.Deliveries[0].ID != "whd-a" || dfirst.Deliveries[1].ID != "whd-m" {
		t.Fatalf("deliveries first page = %v, want newest two", deliveryIDs(dfirst.Deliveries))
	}
	if dfirst.Next == "" {
		t.Fatal("deliveries first page set no Next cursor")
	}
	dsecond, err := h.services.Webhooks.ListWebhookDeliveries(ctx, created[0],
		app.WebhookDeliveryFilter{Cursor: dfirst.Next, Limit: 2})
	if err != nil {
		t.Fatalf("deliveries from cursor: %v", err)
	}
	if len(dsecond.Deliveries) != 1 || dsecond.Deliveries[0].ID != "whd-z" {
		t.Fatalf("deliveries second page = %v, want the oldest alone", deliveryIDs(dsecond.Deliveries))
	}
	if dsecond.Next != "" {
		t.Fatalf("deliveries second page set Next = %q, want none", dsecond.Next)
	}
}

func webhookIDs(ws []app.Webhook) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.ID
	}
	return out
}

func deliveryIDs(ds []app.WebhookDelivery) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.ID
	}
	return out
}
