// Package webhook delivers the platform's own events to operator-registered endpoints, as
// signed HTTP POSTs with bounded retries (#62).
//
// The boundary this package keeps: the event bus is never blocked by an endpoint. The engine
// consumes bus events into a delivery table (a store write, never a network call) and delivers
// from that table per subscription, so a dead endpoint spends only its own retry budget. The
// payload a receiver sees is frozen at enqueue: every attempt of one delivery sends the same
// bytes, so a signature that verified once holds for every retry.
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// Header names a receiver verifies with.
const (
	HeaderDeliveryID = "Aegis-Delivery-Id"
	HeaderTimestamp  = "Aegis-Timestamp"
	HeaderSignature  = "Aegis-Signature"
)

// Envelope is the request body of one delivery. It is self-contained - id, timestamp and the
// event - so a receiver's logs and replay checks read one object, not a body plus headers.
type Envelope struct {
	ID        string       `json:"id"`
	Timestamp string       `json:"timestamp"`
	Event     EventPayload `json:"event"`
}

// EventPayload is the event as delivered. Data is the producer's payload with client data
// removed unless the subscription asked for it.
type EventPayload struct {
	Type     string          `json:"type"`
	Sequence uint64          `json:"sequence"`
	At       string          `json:"at,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
}

// BuildEnvelope freezes one event into the bytes a receiver will see, with every
// client-identifying key stripped from the payload recursively. The same bytes are stored and
// signed, so stripping is not a per-attempt transform that could differ between attempts.
func BuildEnvelope(id string, at time.Time, ev events.Event) ([]byte, error) {
	data, err := stripClientKeys(ev.Payload)
	if err != nil {
		return nil, err
	}
	return marshalEnvelope(id, at, ev, data)
}

// BuildEnvelopeWithClientData is BuildEnvelope for a subscription whose include_client_data
// opt-in the caller has already read from the row: the client fields stay in the frozen bytes.
// The opt-in is decided once, at enqueue, by the code that read the subscription - the envelope
// builders are two shapes, not one shape with a switch inside it.
func BuildEnvelopeWithClientData(id string, at time.Time, ev events.Event) ([]byte, error) {
	return marshalEnvelope(id, at, ev, ev.Payload)
}

func marshalEnvelope(id string, at time.Time, ev events.Event, data json.RawMessage) ([]byte, error) {
	env := Envelope{
		ID:        id,
		Timestamp: at.UTC().Format(time.RFC3339Nano),
		Event: EventPayload{
			Type:     ev.Type,
			Sequence: ev.Sequence,
			At:       ev.At.UTC().Format(time.RFC3339),
			Data:     data,
		},
	}
	body, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("webhook: marshal delivery %s: %w", id, err)
	}
	return body, nil
}

// clientKeyPrefixes are the payload keys treated as client data. A dotted event type carries
// whatever its producer put in the payload; today's producers carry no client identifiers, so
// this filter is a default-deny boundary that a future event type (a detection finding, a
// query-shaped fact) inherits instead of having to be retrofitted.
const (
	clientKeyPrefix = "client_"
	clientKeyExact  = "clients"
)

// stripClientKeys removes client-identifying keys from a JSON payload, recursively, and returns
// the re-encoded bytes. An empty or null payload passes through unchanged. A payload that is
// not an object or array (a bare string or number) also passes: it identifies no client.
func stripClientKeys(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("webhook: strip client keys: %w", err)
	}
	v = stripValue(v)
	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("webhook: strip client keys: %w", err)
	}
	return out, nil
}

func stripValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if strings.HasPrefix(k, clientKeyPrefix) || k == clientKeyExact {
				continue
			}
			out[k] = stripValue(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = stripValue(val)
		}
		return out
	default:
		return v
	}
}

// TimestampHeader is the header value for a delivery time: whole unix seconds, the unit a
// receiver's tolerance check compares without parsing a format.
func TimestampHeader(at time.Time) string {
	return fmt.Sprintf("%d", at.Unix())
}

// Sign produces the Aegis-Signature header value: HMAC-SHA256 over
// "<delivery id>.<timestamp>.<body>", prefixed with the scheme version a verifier picks.
// The timestamp is the exact header value, so what was signed and what was sent cannot disagree.
func Sign(secret, deliveryID, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(deliveryID + "." + timestamp + "."))
	_, _ = mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify checks a signature with the same rule Sign used, in constant time. It exists so the
// receiver-side recipe in the runbook and this package cannot drift apart.
func Verify(secret, deliveryID, timestamp string, body []byte, signature string) bool {
	want := Sign(secret, deliveryID, timestamp, body)
	return hmac.Equal([]byte(want), []byte(signature))
}
