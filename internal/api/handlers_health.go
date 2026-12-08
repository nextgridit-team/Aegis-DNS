package api

import (
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// handleHealthz answers liveness only.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Services.Health.Healthz(r.Context()))
}

// handleReadyz answers readiness. The payload names each check, and a 503 carries the same
// information in a problem body so an agent needs one read, not a log dive.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ready, err := s.Services.Health.Readyz(r.Context())
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ready)
}

// handleStatus is the composite read: engine readiness, generation provenance and the
// feeds that have gone stale, in one call.
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.Services.Intelligence.PublishStatus(r.Context())
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// bodyOf is a small helper for handlers that need to refuse a missing id early.
func pathID(r *http.Request) string { return r.PathValue("id") }

var _ = app.ScopeRead
