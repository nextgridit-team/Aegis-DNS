package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
	"github.com/nextgridit-team/aegis-dns/internal/webhook"
)

// WebhookStore is the persistence seam for event-delivery subscriptions (#62). It is satisfied
// by *storage.Store.
type WebhookStore interface {
	CreateWebhookSubscription(ctx context.Context, w storage.WebhookSubscriptionRow) error
	GetWebhookSubscription(ctx context.Context, id string) (storage.WebhookSubscriptionRow, error)
	ListWebhookSubscriptions(ctx context.Context, cursor string, limit int) ([]storage.WebhookSubscriptionRow, error)
	DeleteWebhookSubscription(ctx context.Context, id string) (bool, error)
	ListWebhookDeliveries(ctx context.Context, subscriptionID, state, cursor string, limit int) ([]storage.WebhookDeliveryRow, error)
}

// WebhookService is the admin surface for event-delivery subscriptions. Every method is
// admin-scoped: an endpoint URL names infrastructure, and a signing secret's existence is not
// a read-level fact. Delivery state is part of the same surface because "is my endpoint
// receiving anything" is the first question an operator asks after registering one.
type WebhookService interface {
	// ListWebhooks [read] [scope: admin] pages subscriptions, newest first.
	ListWebhooks(ctx context.Context, f WebhookFilter) (WebhookPage, error)
	// GetWebhook [read] [scope: admin] returns one subscription. It never carries the
	// secret: the create response is the only place the secret crosses the wire.
	GetWebhook(ctx context.Context, id string) (Webhook, error)
	// CreateWebhook [mutate] [scope: admin] registers an endpoint. The response carries the
	// signing secret exactly once.
	CreateWebhook(ctx context.Context, spec WebhookSpec) (WebhookCreated, error)
	// DeleteWebhook [mutate] [scope: admin] removes a subscription and its deliveries.
	DeleteWebhook(ctx context.Context, id string) error
	// ListWebhookDeliveries [read] [scope: admin] pages one subscription's delivery
	// attempts, newest first, optionally filtered by state.
	ListWebhookDeliveries(ctx context.Context, subscriptionID string, f WebhookDeliveryFilter) (WebhookDeliveryPage, error)
}

// WebhookSpec is the authoring body of a subscription.
type WebhookSpec struct {
	URL                 string   `json:"url"`
	EventTypes          []string `json:"event_types"`
	IncludeClientData   bool     `json:"include_client_data"`
	AllowPrivateAddress bool     `json:"allow_private_addresses"`
}

// Webhook is the read view of a subscription. There is no secret field at all, so no read path
// can serialize it by accident; the storage row keeps it, the signer reads it, and nothing
// else does.
type Webhook struct {
	ID                  string    `json:"id"`
	URL                 string    `json:"url"`
	EventTypes          []string  `json:"event_types"`
	IncludeClientData   bool      `json:"include_client_data"`
	AllowPrivateAddress bool      `json:"allow_private_addresses"`
	CreatedBy           string    `json:"created_by"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// WebhookCreated is the create response: the subscription plus the signing secret, which is
// shown here and never again. An operator who loses it deletes and re-registers the endpoint.
type WebhookCreated struct {
	Webhook
	Secret string `json:"secret"`
}

// WebhookDelivery is the read view of one delivery attempt record.
type WebhookDelivery struct {
	ID             string     `json:"id"`
	SubscriptionID string     `json:"subscription_id"`
	EventType      string     `json:"event_type"`
	EventSeq       uint64     `json:"event_seq"`
	Payload        string     `json:"payload"`
	Attempts       int        `json:"attempts"`
	State          string     `json:"state"`
	NextAttemptAt  time.Time  `json:"next_attempt_at"`
	LastStatus     int        `json:"last_status"`
	LastError      string     `json:"last_error,omitempty"`
	DeliveredAt    *time.Time `json:"delivered_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// WebhookFilter pages subscriptions.
type WebhookFilter struct {
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// WebhookPage is one page of subscriptions.
type WebhookPage struct {
	Webhooks []Webhook `json:"webhooks"`
	Next     string    `json:"next,omitempty"`
}

// WebhookDeliveryFilter pages one subscription's deliveries.
type WebhookDeliveryFilter struct {
	State  string `json:"state,omitempty"`
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// WebhookDeliveryPage is one page of delivery records.
type WebhookDeliveryPage struct {
	Deliveries []WebhookDelivery `json:"deliveries"`
	Next       string            `json:"next,omitempty"`
}

type webhookService struct{ base }

// knownEventTypes is the set a subscription's filter may name. A filter that names a type
// nobody emits is a subscription that never fires, so it is refused at authoring time with
// the vocabulary it may draw from.
func knownEventTypes() map[string]bool {
	out := make(map[string]bool)
	for _, t := range events.KnownTypes() {
		out[t] = true
	}
	return out
}

func webhookView(w storage.WebhookSubscriptionRow) Webhook {
	return Webhook{
		ID:                  w.ID,
		URL:                 w.URL,
		EventTypes:          w.EventTypes,
		IncludeClientData:   w.IncludeClientData,
		AllowPrivateAddress: w.AllowPrivateAddress,
		CreatedBy:           w.CreatedBy,
		CreatedAt:           w.CreatedAt,
		UpdatedAt:           w.UpdatedAt,
	}
}

func deliveryView(d storage.WebhookDeliveryRow) WebhookDelivery {
	return WebhookDelivery{
		ID:             d.ID,
		SubscriptionID: d.SubscriptionID,
		EventType:      d.EventType,
		EventSeq:       d.EventSeq,
		Payload:        d.Payload,
		Attempts:       d.Attempts,
		State:          d.State,
		NextAttemptAt:  d.NextAttemptAt,
		LastStatus:     d.LastStatus,
		LastError:      d.LastError,
		DeliveredAt:    d.DeliveredAt,
		CreatedAt:      d.CreatedAt,
	}
}

// ListWebhooks pages subscriptions.
func (s *webhookService) ListWebhooks(ctx context.Context, f WebhookFilter) (WebhookPage, error) {
	if _, err := s.authorize(ctx, op{action: "webhook.list", objectType: "webhook", need: ScopeAdmin}); err != nil {
		return WebhookPage{}, err
	}
	limit := s.limit(f.Limit)
	raw, err := s.deps.Webhooks.ListWebhookSubscriptions(ctx, f.Cursor, limit+1)
	if err != nil {
		return WebhookPage{}, Internal(err.Error())
	}
	page := WebhookPage{Webhooks: []Webhook{}}
	for _, w := range raw[:min(len(raw), limit)] {
		page.Webhooks = append(page.Webhooks, webhookView(w))
	}
	if len(raw) > limit {
		page.Next = storage.WebhookSubscriptionCursor(raw[limit-1])
	}
	return page, nil
}

// GetWebhook returns one subscription, secret never included.
func (s *webhookService) GetWebhook(ctx context.Context, id string) (Webhook, error) {
	if _, err := s.authorize(ctx, op{action: "webhook.get", objectType: "webhook", objectID: id, need: ScopeAdmin}); err != nil {
		return Webhook{}, err
	}
	w, err := s.deps.Webhooks.GetWebhookSubscription(ctx, id)
	if errors.Is(err, storage.ErrNoSuchWebhook) {
		return Webhook{}, NotFound("webhook subscription", id)
	}
	if err != nil {
		return Webhook{}, Internal(err.Error())
	}
	return webhookView(w), nil
}

// CreateWebhook registers an endpoint and returns its signing secret exactly once. The URL is
// validated against the same address policy deliveries dial with, so a misconfiguration is
// refused at authoring time rather than discovered on a delivery that never arrives.
func (s *webhookService) CreateWebhook(ctx context.Context, spec WebhookSpec) (WebhookCreated, error) {
	p, err := s.authorize(ctx, op{action: "webhook.create", objectType: "webhook", need: ScopeAdmin})
	if err != nil {
		return WebhookCreated{}, err
	}
	if err := validateWebhookSpec(spec); err != nil {
		return WebhookCreated{}, err
	}
	now := s.now()
	row := storage.WebhookSubscriptionRow{
		ID:                  s.id("whk"),
		URL:                 spec.URL,
		EventTypes:          spec.EventTypes,
		IncludeClientData:   spec.IncludeClientData,
		AllowPrivateAddress: spec.AllowPrivateAddress,
		Secret:              s.id("whs"),
		CreatedBy:           p.AgentID,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := s.deps.Webhooks.CreateWebhookSubscription(ctx, row); err != nil {
		return WebhookCreated{}, Internal(err.Error())
	}
	if err := s.auditResult(ctx, p, op{action: "webhook.create", objectType: "webhook", objectID: row.ID},
		audit.OutcomeAllowed, fmt.Sprintf("endpoint %s for %s", spec.URL, strings.Join(spec.EventTypes, ", "))); err != nil {
		return WebhookCreated{}, err
	}
	return WebhookCreated{Webhook: webhookView(row), Secret: row.Secret}, nil
}

// validateWebhookSpec refuses what deliveries would refuse anyway, at the moment the operator
// is still looking at the request.
func validateWebhookSpec(spec WebhookSpec) error {
	if spec.URL == "" {
		return Invalid("url", "a subscription must name the endpoint to deliver to")
	}
	policy := webhook.AddressPolicy{AllowPrivate: spec.AllowPrivateAddress}
	if err := policy.CheckURL(spec.URL); err != nil {
		return Invalid("url", err.Error())
	}
	if len(spec.EventTypes) == 0 {
		return Invalid("event_types", "a subscription must name at least one event type; there is no catch-all, so a new type is never silently delivered")
	}
	known := knownEventTypes()
	for _, t := range spec.EventTypes {
		if !known[t] {
			return Invalid("event_types", fmt.Sprintf("unknown event type %q; the vocabulary this build publishes is: %s", t, strings.Join(events.KnownTypes(), ", ")))
		}
	}
	return nil
}

// DeleteWebhook removes a subscription. Its pending deliveries go with it: an endpoint an
// operator removed is not a backlog the platform owes.
func (s *webhookService) DeleteWebhook(ctx context.Context, id string) error {
	p, err := s.authorize(ctx, op{action: "webhook.delete", objectType: "webhook", objectID: id, need: ScopeAdmin})
	if err != nil {
		return err
	}
	existed, err := s.deps.Webhooks.DeleteWebhookSubscription(ctx, id)
	if err != nil {
		return Internal(err.Error())
	}
	if !existed {
		// The denial is audited with the same shape any refusal gets, because "an admin tried
		// to remove a webhook that was not there" is a fact worth having after the fact. A
		// broken audit write is returned, not swallowed: a caller told "not found" while the
		// log has a hole has been misled the same way auditResult's callers would be.
		if _, err := s.record(ctx, p, op{action: "webhook.delete", objectType: "webhook", objectID: id}, audit.OutcomeDenied, "no such subscription"); err != nil {
			return Internal("the denial completed but its audit entry could not be written: " + err.Error())
		}
		return NotFound("webhook subscription", id)
	}
	return s.auditResult(ctx, p, op{action: "webhook.delete", objectType: "webhook", objectID: id},
		audit.OutcomeAllowed, "")
}

// validDeliveryState is the closed set the deliveries filter accepts: the empty filter means
// every state. A delivery is pending, delivered or failed - there is no fourth state to ask for.
func validDeliveryState(state string) bool {
	switch state {
	case "", storage.WebhookPending, storage.WebhookDelivered, storage.WebhookFailed:
		return true
	}
	return false
}

// ListWebhookDeliveries pages one subscription's delivery records, newest first.
func (s *webhookService) ListWebhookDeliveries(ctx context.Context, subscriptionID string, f WebhookDeliveryFilter) (WebhookDeliveryPage, error) {
	if _, err := s.authorize(ctx, op{action: "webhook.deliveries", objectType: "webhook", objectID: subscriptionID, need: ScopeAdmin}); err != nil {
		return WebhookDeliveryPage{}, err
	}
	if !validDeliveryState(f.State) {
		return WebhookDeliveryPage{}, Invalid("state", fmt.Sprintf("unknown delivery state %q; a delivery is %s, %s or %s", f.State, storage.WebhookPending, storage.WebhookDelivered, storage.WebhookFailed))
	}
	if _, err := s.deps.Webhooks.GetWebhookSubscription(ctx, subscriptionID); err != nil {
		if errors.Is(err, storage.ErrNoSuchWebhook) {
			return WebhookDeliveryPage{}, NotFound("webhook subscription", subscriptionID)
		}
		return WebhookDeliveryPage{}, Internal(err.Error())
	}
	limit := s.limit(f.Limit)
	raw, err := s.deps.Webhooks.ListWebhookDeliveries(ctx, subscriptionID, f.State, f.Cursor, limit+1)
	if err != nil {
		return WebhookDeliveryPage{}, Internal(err.Error())
	}
	page := WebhookDeliveryPage{Deliveries: []WebhookDelivery{}}
	for _, d := range raw[:min(len(raw), limit)] {
		page.Deliveries = append(page.Deliveries, deliveryView(d))
	}
	if len(raw) > limit {
		page.Next = storage.WebhookDeliveryCursor(raw[limit-1])
	}
	return page, nil
}
