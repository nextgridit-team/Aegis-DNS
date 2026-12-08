package app

import (
	"context"
	"strings"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// IdempotencyStore is the repository seam for retry-safe mutation results.
type IdempotencyStore interface {
	GetIdempotent(ctx context.Context, id string) (storage.IdempotentRecord, bool, error)
	ClaimIdempotent(ctx context.Context, id, tokenID, route, method, bodyHash string) (bool, error)
	CompleteIdempotent(ctx context.Context, id string, status int, body []byte) error
	DeleteIdempotent(ctx context.Context, id string) error
}

// IdempotencyBegin is the decision for one keyed request.
type IdempotencyBegin struct {
	// Found means a completed result exists for the key; Status and Body are it.
	Found  bool
	Status int
	Body   []byte
	// Conflict is set when the key exists but must not be replayed: a different body, or a
	// claim whose effect may or may not have happened.
	Conflict string
}

// IdempotencyService makes a keyed mutation at-most-once (M3.5 criterion 5). The key is
// scoped to the credential and the route, so one agent's key cannot replay another's
// response.
//
// The record is a write-ahead claim: Begin inserts it before the mutation runs, Complete
// stores the result, and a retry that finds an open claim is refused rather than re-applied.
// This is what closes the crash window - there is no moment at which an effect exists and no
// record does, because the record was written first. A claim whose request returned a 4xx is
// deleted (nothing happened); a claim left behind by a crash or a failed Complete is reported
// as a conflict, which is fail-closed: unknown outcome, never a second application.
type IdempotencyService interface {
	Begin(ctx context.Context, key, bodyHash string) (IdempotencyBegin, error)
	Complete(ctx context.Context, key string, status int, body []byte) error
	Abandon(ctx context.Context, key string) error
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

func (s *idempotencyService) Begin(ctx context.Context, key, bodyHash string) (IdempotencyBegin, error) {
	if s.deps.Idempotency == nil {
		return IdempotencyBegin{}, nil
	}
	id, tokenID, err := s.keyOf(ctx, key)
	if err != nil {
		return IdempotencyBegin{}, err
	}
	call := CallFrom(ctx)
	created, err := s.deps.Idempotency.ClaimIdempotent(ctx, id, tokenID, call.Route, call.Method, bodyHash)
	if err != nil {
		return IdempotencyBegin{}, Internal(err.Error())
	}
	if created {
		return IdempotencyBegin{}, nil
	}
	rec, found, err := s.deps.Idempotency.GetIdempotent(ctx, id)
	if err != nil {
		return IdempotencyBegin{}, Internal(err.Error())
	}
	if !found {
		// The claim vanished between the insert and the read. Refusing is the only safe
		// answer: whether the mutation ran is unknown.
		return IdempotencyBegin{}, Internal("idempotency claim disappeared; outcome unknown")
	}
	if rec.State != storage.IdempotentComplete {
		return IdempotencyBegin{Conflict: "a previous attempt with this Idempotency-Key is still in progress, or its outcome is unknown (the process stopped before storing the result); it was not re-applied"}, nil
	}
	if rec.BodyHash != "" && rec.BodyHash != bodyHash {
		return IdempotencyBegin{Conflict: "this Idempotency-Key was already used with a different request body; the stored result is for the original body and was not replayed"}, nil
	}
	return IdempotencyBegin{Found: true, Status: rec.Status, Body: rec.Body}, nil
}

func (s *idempotencyService) Complete(ctx context.Context, key string, status int, body []byte) error {
	if s.deps.Idempotency == nil {
		return nil
	}
	id, _, err := s.keyOf(ctx, key)
	if err != nil {
		return err
	}
	if err := s.deps.Idempotency.CompleteIdempotent(ctx, id, status, body); err != nil {
		return Internal(err.Error())
	}
	return nil
}

func (s *idempotencyService) Abandon(ctx context.Context, key string) error {
	if s.deps.Idempotency == nil {
		return nil
	}
	id, _, err := s.keyOf(ctx, key)
	if err != nil {
		return err
	}
	if err := s.deps.Idempotency.DeleteIdempotent(ctx, id); err != nil {
		return Internal(err.Error())
	}
	return nil
}
