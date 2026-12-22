package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Webhook subscription and delivery rows (#62). The subscription's Secret is the HMAC key
// deliveries are signed with: it is read only by the signer, never by a listing, and the app
// layer's view of a subscription has no field for it, so a read path cannot serialize it by
// accident.

// WebhookSubscriptionRow is one registered endpoint.
type WebhookSubscriptionRow struct {
	ID                  string
	URL                 string
	EventTypes          []string
	IncludeClientData   bool
	AllowPrivateAddress bool
	Secret              string
	CreatedBy           string
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// WebhookDeliveryRow is one event matched to one subscription, with its attempt state. Payload
// is the exact request body: it is frozen at enqueue so every retry sends the bytes the first
// attempt signed, and a receiver that verified one attempt can verify them all.
type WebhookDeliveryRow struct {
	ID             string
	SubscriptionID string
	EventType      string
	EventSeq       uint64
	Payload        string
	Attempts       int
	State          string
	NextAttemptAt  time.Time
	LastStatus     int
	LastError      string
	DeliveredAt    *time.Time
	CreatedAt      time.Time
}

// Delivery states.
const (
	WebhookPending   = "pending"
	WebhookDelivered = "delivered"
	WebhookFailed    = "failed"
)

// ErrNoSuchWebhook is returned when an id names no subscription.
var ErrNoSuchWebhook = errors.New("storage: no such webhook subscription")

// CreateWebhookSubscription inserts a subscription. EventTypes is stored as a JSON array so the
// filter reads as it was authored.
func (s *Store) CreateWebhookSubscription(ctx context.Context, w WebhookSubscriptionRow) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	if w.ID == "" || w.URL == "" || len(w.EventTypes) == 0 || w.Secret == "" || w.CreatedBy == "" {
		return errors.New("storage: webhook id, url, event types, secret and creator are required")
	}
	types, err := json.Marshal(w.EventTypes)
	if err != nil {
		return fmt.Errorf("storage: marshal webhook event types: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO webhook_subscriptions (id, url, event_types, include_client_data,
		                                    allow_private_addresses, secret, created_by,
		                                    created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		w.ID, w.URL, string(types), sqliteBool[w.IncludeClientData], sqliteBool[w.AllowPrivateAddress],
		w.Secret, w.CreatedBy, formatTime(w.CreatedAt), formatTime(w.UpdatedAt))
	if err != nil {
		return fmt.Errorf("storage: create webhook subscription: %w", err)
	}
	return nil
}

const webhookSubscriptionSelect = `SELECT id, url, event_types, include_client_data,
	allow_private_addresses, secret, created_by, created_at, updated_at
	FROM webhook_subscriptions`

// webhookSubscriptionListSelect is the listing's read: every field the listing surfaces except
// the secret. The by-id read above stays the only secret-bearing query, so the comments that
// confine the secret to the signer name a property the queries actually have.
const webhookSubscriptionListSelect = `SELECT id, url, event_types, include_client_data,
	allow_private_addresses, created_by, created_at, updated_at
	FROM webhook_subscriptions`

// webhookSubscriptionScan holds the raw column values both subscription scans read, so the
// shared decode takes one value instead of six.
type webhookSubscriptionScan struct {
	types     string
	inclPriv  int
	allowPriv int
	createdAt string
	updatedAt string
}

func scanWebhookSubscription(row interface{ Scan(...any) error }) (WebhookSubscriptionRow, error) {
	var w WebhookSubscriptionRow
	var s webhookSubscriptionScan
	if err := row.Scan(&w.ID, &w.URL, &s.types, &s.inclPriv, &s.allowPriv, &w.Secret, &w.CreatedBy,
		&s.createdAt, &s.updatedAt); err != nil {
		return WebhookSubscriptionRow{}, err
	}
	return finishWebhookSubscription(w, s)
}

// scanWebhookSubscriptionSummary reads the listing's shape; the row it returns has no secret
// because the query it reads never selected one.
func scanWebhookSubscriptionSummary(row interface{ Scan(...any) error }) (WebhookSubscriptionRow, error) {
	var w WebhookSubscriptionRow
	var s webhookSubscriptionScan
	if err := row.Scan(&w.ID, &w.URL, &s.types, &s.inclPriv, &s.allowPriv, &w.CreatedBy,
		&s.createdAt, &s.updatedAt); err != nil {
		return WebhookSubscriptionRow{}, err
	}
	return finishWebhookSubscription(w, s)
}

func finishWebhookSubscription(w WebhookSubscriptionRow, s webhookSubscriptionScan) (WebhookSubscriptionRow, error) {
	if err := json.Unmarshal([]byte(s.types), &w.EventTypes); err != nil {
		return WebhookSubscriptionRow{}, fmt.Errorf("storage: webhook %s event types: %w", w.ID, err)
	}
	w.IncludeClientData = s.inclPriv != 0
	w.AllowPrivateAddress = s.allowPriv != 0
	var err error
	if w.CreatedAt, err = parseTime(s.createdAt); err != nil {
		return WebhookSubscriptionRow{}, fmt.Errorf("storage: webhook %s created_at: %w", w.ID, err)
	}
	if w.UpdatedAt, err = parseTime(s.updatedAt); err != nil {
		return WebhookSubscriptionRow{}, fmt.Errorf("storage: webhook %s updated_at: %w", w.ID, err)
	}
	return w, nil
}

// GetWebhookSubscription reads one subscription, secret included: this is the signer's read.
func (s *Store) GetWebhookSubscription(ctx context.Context, id string) (WebhookSubscriptionRow, error) {
	if err := s.checkReady(); err != nil {
		return WebhookSubscriptionRow{}, err
	}
	w, err := scanWebhookSubscription(s.db.QueryRowContext(ctx, webhookSubscriptionSelect+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return WebhookSubscriptionRow{}, ErrNoSuchWebhook
	}
	if err != nil {
		return WebhookSubscriptionRow{}, fmt.Errorf("storage: read webhook subscription: %w", err)
	}
	return w, nil
}

// WebhookSubscriptionCursor is the keyset cursor that resumes a subscription listing after w.
// The listing orders by (created_at, id), so both halves travel in the stored form.
func WebhookSubscriptionCursor(w WebhookSubscriptionRow) string {
	return Cursor(formatTime(w.CreatedAt), w.ID)
}

// ListWebhookSubscriptions pages subscriptions newest-first. The order is (created_at, id)
// because the ids are random hex and order nothing; the cursor is the last row's keyset,
// built by WebhookSubscriptionCursor. The engine walks every page and matches by event type
// in memory: a deployment holds a handful of endpoints, and a join table would be machinery
// for a cardinality this surface does not have.
func (s *Store) ListWebhookSubscriptions(ctx context.Context, cursor string, limit int) ([]WebhookSubscriptionRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	q := webhookSubscriptionListSelect + ` WHERE 1 = 1`
	args := []any{}
	if cursor != "" {
		if at, id, ok := splitCursor(cursor); ok {
			q += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
			args = append(args, at, at, id)
		}
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list webhook subscriptions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []WebhookSubscriptionRow
	for rows.Next() {
		w, err := scanWebhookSubscriptionSummary(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list webhook subscriptions: %w", err)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// DeleteWebhookSubscription removes a subscription and its deliveries, and reports whether the
// id named one. The cascade is the point: deliveries for a deleted endpoint are not an
// operator's backlog.
func (s *Store) DeleteWebhookSubscription(ctx context.Context, id string) (bool, error) {
	if err := s.checkReady(); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM webhook_subscriptions WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("storage: delete webhook subscription: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: delete webhook subscription: %w", err)
	}
	return n == 1, nil
}

// InsertWebhookDelivery enqueues one delivery for one subscription.
func (s *Store) InsertWebhookDelivery(ctx context.Context, d WebhookDeliveryRow) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	if d.ID == "" || d.SubscriptionID == "" || d.Payload == "" || d.State == "" {
		return errors.New("storage: delivery id, subscription, payload and state are required")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO webhook_deliveries (id, subscription_id, event_type, event_seq, payload,
		                                attempts, state, next_attempt_at, last_status, last_error,
		                                delivered_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, '', NULL, ?)`,
		d.ID, d.SubscriptionID, d.EventType, d.EventSeq, d.Payload, d.Attempts, d.State,
		formatTime(d.NextAttemptAt), formatTime(d.CreatedAt))
	if err != nil {
		return fmt.Errorf("storage: insert webhook delivery: %w", err)
	}
	return nil
}

const webhookDeliverySelect = `SELECT id, subscription_id, event_type, event_seq, payload,
	attempts, state, next_attempt_at, COALESCE(last_status, 0), COALESCE(last_error, ''),
	delivered_at, created_at
	FROM webhook_deliveries`

func scanWebhookDelivery(row interface{ Scan(...any) error }) (WebhookDeliveryRow, error) {
	var d WebhookDeliveryRow
	var next, created string
	var deliveredAt sql.NullString
	if err := row.Scan(&d.ID, &d.SubscriptionID, &d.EventType, &d.EventSeq, &d.Payload,
		&d.Attempts, &d.State, &next, &d.LastStatus, &d.LastError, &deliveredAt, &created); err != nil {
		return WebhookDeliveryRow{}, err
	}
	var err error
	if d.NextAttemptAt, err = parseTime(next); err != nil {
		return WebhookDeliveryRow{}, fmt.Errorf("storage: delivery %s next_attempt_at: %w", d.ID, err)
	}
	if d.CreatedAt, err = parseTime(created); err != nil {
		return WebhookDeliveryRow{}, fmt.Errorf("storage: delivery %s created_at: %w", d.ID, err)
	}
	if deliveredAt.Valid {
		t, err := parseTime(deliveredAt.String)
		if err != nil {
			return WebhookDeliveryRow{}, fmt.Errorf("storage: delivery %s delivered_at: %w", d.ID, err)
		}
		d.DeliveredAt = &t
	}
	return d, nil
}

// ListDueWebhookDeliveries returns pending rows whose next attempt is due, oldest first, at
// most limit of them. This is the dispatcher's only read: it never holds a transaction across
// a network call.
func (s *Store) ListDueWebhookDeliveries(ctx context.Context, now time.Time, limit int) ([]WebhookDeliveryRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		webhookDeliverySelect+` WHERE state = ? AND next_attempt_at <= ? ORDER BY next_attempt_at LIMIT ?`,
		WebhookPending, formatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("storage: list due webhook deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []WebhookDeliveryRow
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list due webhook deliveries: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// WebhookDeliveryUpdate is one attempt's outcome: the state the row moves to, the attempt
// count after it, the status and error the endpoint gave, and the row's new schedule. A
// delivered or failed state is terminal; pending carries the next attempt time the caller
// computed, and a nil DeliveredAt means not yet delivered.
type WebhookDeliveryUpdate struct {
	State         string
	Attempts      int
	LastStatus    int
	LastError     string
	NextAttemptAt time.Time
	DeliveredAt   *time.Time
}

// CompleteWebhookDelivery records one attempt's outcome for a delivery row.
func (s *Store) CompleteWebhookDelivery(ctx context.Context, id string, u WebhookDeliveryUpdate) error {
	if err := s.checkReady(); err != nil {
		return err
	}
	var delivered sql.NullString
	if u.DeliveredAt != nil {
		delivered = sql.NullString{String: formatTime(*u.DeliveredAt), Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE webhook_deliveries
		SET state = ?, attempts = ?, last_status = ?, last_error = ?, next_attempt_at = ?, delivered_at = ?
		WHERE id = ?`,
		u.State, u.Attempts, u.LastStatus, u.LastError, formatTime(u.NextAttemptAt), delivered, id)
	if err != nil {
		return fmt.Errorf("storage: record webhook delivery result: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("storage: record webhook delivery result: %w", err)
	}
	if n != 1 {
		return ErrNoSuchWebhookDelivery
	}
	return nil
}

// ErrNoSuchWebhookDelivery is returned when a delivery id names no row.
var ErrNoSuchWebhookDelivery = errors.New("storage: no such webhook delivery")

// WebhookDeliveryCursor is the keyset cursor that resumes a delivery listing after d. The
// listing orders by (created_at, id), so both halves travel in the stored form.
func WebhookDeliveryCursor(d WebhookDeliveryRow) string {
	return Cursor(formatTime(d.CreatedAt), d.ID)
}

// ListWebhookDeliveries pages one subscription's deliveries newest-first, optionally filtered
// by state. The order is (created_at, id) because the ids are random hex and order nothing;
// the cursor is the last row's keyset, built by WebhookDeliveryCursor. This is the failure
// surface an operator reads.
func (s *Store) ListWebhookDeliveries(ctx context.Context, subscriptionID, state, cursor string, limit int) ([]WebhookDeliveryRow, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	q := webhookDeliverySelect + ` WHERE subscription_id = ?`
	args := []any{subscriptionID}
	if state != "" {
		q += ` AND state = ?`
		args = append(args, state)
	}
	if cursor != "" {
		if at, id, ok := splitCursor(cursor); ok {
			q += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
			args = append(args, at, at, id)
		}
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list webhook deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []WebhookDeliveryRow
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("storage: list webhook deliveries: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneWebhookDeliveries removes finished deliveries older than the cutoff, keeping the newest
// keep rows per subscription so the failure surface still shows recent history after a busy
// period. Pending rows are never pruned: an undelivered event is a promise, not history.
func (s *Store) PruneWebhookDeliveries(ctx context.Context, before time.Time, keep int) (int64, error) {
	if err := s.checkReady(); err != nil {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM webhook_deliveries WHERE id IN (
			SELECT id FROM webhook_deliveries
			WHERE state IN (?, ?) AND created_at < ?
			  AND id NOT IN (
				SELECT id FROM webhook_deliveries AS d2
				WHERE d2.subscription_id = webhook_deliveries.subscription_id
				  AND d2.state IN (?, ?)
				ORDER BY d2.created_at DESC, d2.id DESC LIMIT ?
			  )
		)`,
		WebhookDelivered, WebhookFailed, formatTime(before),
		WebhookDelivered, WebhookFailed, keep)
	if err != nil {
		return 0, fmt.Errorf("storage: prune webhook deliveries: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("storage: prune webhook deliveries: %w", err)
	}
	return n, nil
}

// sqliteBool is the integer SQLite stores for a bool, by lookup rather than a branch: the
// scanner inverts it with != 0, so it is data the row carries, not control flow.
var sqliteBool = map[bool]int{false: 0, true: 1}
