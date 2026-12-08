package api

import (
	"bytes"
	"net/http"
)

// withIdempotency replays the first result of a keyed mutation. The header is optional: a
// caller that does not send Idempotency-Key gets the ordinary behaviour. It runs after
// withPrincipal, because the key is scoped to the credential that sent it.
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
		status, body, found, err := s.Services.Idempotency.Replay(r.Context(), key)
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		if found {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return
		}

		cw := &captureWriter{ResponseWriter: w}
		next.ServeHTTP(cw, r)
		// Only a success is worth replaying: a 4xx/5xx retry should get a fresh attempt.
		if cw.status >= 200 && cw.status < 300 {
			if err := s.Services.Idempotency.Save(r.Context(), key, cw.status, cw.body.Bytes()); err != nil {
				// The mutation happened; failing the response now would invite the retry the
				// key exists to prevent. The original result is returned and the save failure
				// is logged for the operator.
				s.Log.Error("idempotency save failed", "error", err, "request_id", requestID(r))
			}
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
