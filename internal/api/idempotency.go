package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// withIdempotency makes a keyed mutation at-most-once. The header is optional: a caller that
// does not send Idempotency-Key gets the ordinary behaviour. It runs after withPrincipal,
// because the key is scoped to the credential that sent it.
//
// The record is claimed before the handler runs. A retry that finds a completed record with
// the same body replays it; a different body under the same key is refused (409) rather than
// answered with a success for an intent that never happened; a claim whose effect is unknown
// is refused (409) rather than re-applied. The claim is what makes "the process died between
// the effect and the stored response" a conflict instead of a double application.
func (s *Server) withIdempotency(rt route, next http.Handler) http.Handler {
	if !rt.Idempotent {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			next.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeProblem(w, r, app.Invalid("body", "could not read the request body"))
			return
		}
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		sum := sha256.Sum256(raw)
		bodyHash := hex.EncodeToString(sum[:])

		begin, err := s.Services.Idempotency.Begin(r.Context(), key, bodyHash)
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		if begin.Conflict != "" {
			writeProblem(w, r, app.Conflict(begin.Conflict))
			return
		}
		if begin.Found {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(begin.Status)
			_, _ = w.Write(begin.Body)
			return
		}

		cw := &captureWriter{ResponseWriter: w}
		next.ServeHTTP(cw, r)
		switch {
		case cw.status >= 200 && cw.status < 300:
			// The effect happened. If the result cannot be stored, the claim remains open
			// and the next retry is refused as an unknown outcome: never applied twice.
			if err := s.Services.Idempotency.Complete(r.Context(), key, cw.status, cw.body.Bytes()); err != nil {
				s.Log.Error("idempotency complete failed; the claim stays open and retries are refused",
					"error", err, "request_id", requestID(r))
			}
		case cw.status >= 400 && cw.status < 500:
			// A client refusal changed nothing, so the claim describes no effect and a
			// corrected retry must not be blocked by it.
			if err := s.Services.Idempotency.Abandon(r.Context(), key); err != nil {
				s.Log.Error("idempotency abandon failed", "error", err, "request_id", requestID(r))
			}
		default:
			// 5xx: the effect may be partial. Leave the claim closed to retries; an
			// operator sees the record rather than a silent second application.
		}
		w.WriteHeader(cw.status)
		_, _ = w.Write(cw.body.Bytes())
	})
}

// captureWriter buffers a handler's body and status so a keyed result can be stored and
// then written to the real connection once. Headers pass through to the embedded writer.
type captureWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (w *captureWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *captureWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(b)
}
