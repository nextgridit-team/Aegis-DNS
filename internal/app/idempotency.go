package app

import (
	"context"
	"strings"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// IdempotencyStore is the repository seam for retry-safe mutation results.
type IdempotencyStore interface {
	GetIdempotent(ctx context.Context, id string) (storage.IdempotentRecord, bool, error)
	PutIdempotent(ctx context.Context, id, tokenID, route, method string, status int, body []byte) error
}

// IdempotencyService replays the original result of a mutation for a repeated
// Idempotency-Key (M3.5 criterion 5). The key is scoped to the credential and the route, so
// one agent's key cannot replay another's response.
type IdempotencyService interface {
	// Replay returns the stored result for key, or found=false when the key is new.
	Replay(ctx context.Context, key string) (status int, body []byte, found bool, err error)
	// Save records the first result for key. A duplicate insert loses and is ignored.
	Save(ctx context.Context, key string, status int, body []byte) error
}

type idempotencyService struct{ base }

// keyOf builds the storage key from the caller, the route and the caller's key. An empty
// key is not scoped at all: the transport must not store one.
func (s *idempotencyService) keyOf(ctx context.Context, key string) (string, string, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", "", Invalid("Idempotency-Key", "must be a non-empty header value")
	}
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return "", "", Unauthenticated("an idempotency key needs an authenticated principal")
	}
	call := CallFrom(ctx)
	if call.Route == "" {
		return "", "", Internal("idempotency key used outside a declared route")
	}
	id := p.TokenID + "|" + call.Method + " " + call.Route + "|" + key
	return id, p.TokenID, nil
}

func (s *idempotencyService) Replay(ctx context.Context, key string) (int, []byte, bool, error) {
	if s.deps.Idempotency == nil {
		return 0, nil, false, nil
	}
	id, _, err := s.keyOf(ctx, key)
	if err != nil {
		return 0, nil, false, err
	}
	rec, found, err := s.deps.Idempotency.GetIdempotent(ctx, id)
	if err != nil {
		return 0, nil, false, Internal(err.Error())
	}
	return rec.Status, rec.Body, found, nil
}

func (s *idempotencyService) Save(ctx context.Context, key string, status int, body []byte) error {
	if s.deps.Idempotency == nil {
		return nil
	}
	id, tokenID, err := s.keyOf(ctx, key)
	if err != nil {
		return err
	}
	call := CallFrom(ctx)
	if err := s.deps.Idempotency.PutIdempotent(ctx, id, tokenID, call.Route, call.Method, status, body); err != nil {
		return Internal(err.Error())
	}
	return nil
}
