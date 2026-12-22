package api

import (
	"net/http"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// handleListFindings pages findings newest behaviour first. The filters are the route
// table's (detector, client_id, status, since, until, cursor, limit) with domain and
// severity, which the query log set the precedent for.
func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	f := app.FindingFilter{
		Detector: r.URL.Query().Get("detector"),
		ClientID: r.URL.Query().Get("client_id"),
		Status:   r.URL.Query().Get("status"),
		Domain:   r.URL.Query().Get("domain"),
		Severity: r.URL.Query().Get("severity"),
		Cursor:   r.URL.Query().Get("cursor"),
		Limit:    queryInt(r, "limit"),
	}
	for _, b := range []struct {
		name string
		into *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v := r.URL.Query().Get(b.name); v != "" {
			ts, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeProblem(w, r, app.Invalid(b.name, "must be RFC 3339"))
				return
			}
			*b.into = ts
		}
	}
	page, err := s.Services.Findings.ListFindings(r.Context(), f)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// handleGetFinding returns one finding, including whether the query log still holds the
// rows its window summarises.
func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	f, err := s.Services.Findings.GetFinding(r.Context(), pathID(r))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// findingStatusBody is one triage decision. status is "acknowledged" or "closed"; a close
// must carry a note, enforced by the service so REST and MCP share the rule.
type findingStatusBody struct {
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

// handleSetFindingStatus acknowledges or closes one finding. A read credential cannot
// reach this handler's service call (403); a close without a note is a 400.
func (s *Server) handleSetFindingStatus(w http.ResponseWriter, r *http.Request) {
	var body findingStatusBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	f, err := s.Services.Findings.SetFindingStatus(r.Context(), pathID(r), app.FindingStatusChange{
		Status: body.Status, Note: body.Note,
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}
