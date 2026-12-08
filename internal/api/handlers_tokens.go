package api

import (
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// tokenIssueBody accepts the contract's TokenRequest and a convenience ttl_seconds field, so
// an agent can express a lifetime without knowing Go's nanosecond encoding.
type tokenIssueBody struct {
	AgentID     string       `json:"agent_id"`
	Scopes      []app.Scope  `json:"scopes,omitempty"`
	TTL         jsonDuration `json:"ttl,omitempty"`
	TTLSeconds  int64        `json:"ttl_seconds,omitempty"`
	Description string       `json:"description,omitempty"`
	ApprovalID  string       `json:"approval_id,omitempty"`
}

func (s *Server) handleIssueToken(w http.ResponseWriter, r *http.Request) {
	var body tokenIssueBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	ttl := body.TTL.Duration
	if body.TTLSeconds != 0 {
		ttl = secondsToDuration(body.TTLSeconds)
	}
	issued, err := s.Services.Auth.IssueToken(r.Context(), app.TokenRequest{
		AgentID:     body.AgentID,
		Scopes:      body.Scopes,
		TTL:         ttl,
		Description: body.Description,
		ApprovalID:  body.ApprovalID,
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, issued)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	page, err := s.Services.Auth.ListTokens(r.Context(), app.TokenFilter{
		AgentID: r.URL.Query().Get("agent_id"),
		Cursor:  r.URL.Query().Get("cursor"),
		Limit:   queryInt(r, "limit"),
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := s.Services.Auth.RevokeToken(r.Context(), pathID(r)); err != nil {
		writeProblem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
