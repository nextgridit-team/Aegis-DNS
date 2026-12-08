package api

import (
	"net/http"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
)

func (s *Server) handleListQueries(w http.ResponseWriter, r *http.Request) {
	f := app.QueryFilter{
		ClientID: r.URL.Query().Get("client_id"),
		Name:     r.URL.Query().Get("name"),
		Action:   r.URL.Query().Get("action"),
		Cursor:   r.URL.Query().Get("cursor"),
		Limit:    queryInt(r, "limit"),
	}
	if v := r.URL.Query().Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeProblem(w, r, app.Invalid("since", "must be RFC 3339"))
			return
		}
		f.Since = t
	}
	if v := r.URL.Query().Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeProblem(w, r, app.Invalid("until", "must be RFC 3339"))
			return
		}
		f.Until = t
	}
	if v := r.URL.Query().Get("rcode"); v != "" {
		n := int(queryInt64(r, "rcode"))
		f.Rcode = &n
	}
	page, err := s.Services.Queries.ListQueries(r.Context(), f)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleGetQuery(w http.ResponseWriter, r *http.Request) {
	id, err := parseInt64(pathID(r))
	if err != nil {
		writeProblem(w, r, app.NotFound("query", pathID(r)))
		return
	}
	q, err := s.Services.Queries.GetQuery(r.Context(), id)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, q)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	f := audit.Filter{
		ActorID:    r.URL.Query().Get("actor_id"),
		Action:     r.URL.Query().Get("action"),
		ObjectType: r.URL.Query().Get("object_type"),
		ObjectID:   r.URL.Query().Get("object_id"),
		Outcome:    r.URL.Query().Get("outcome"),
		Cursor:     r.URL.Query().Get("cursor"),
		Limit:      queryInt(r, "limit"),
	}
	if v := r.URL.Query().Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeProblem(w, r, app.Invalid("from", "must be RFC 3339"))
			return
		}
		f.From = t
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeProblem(w, r, app.Invalid("to", "must be RFC 3339"))
			return
		}
		f.To = t
	}
	page, err := s.Services.Audit.ListAudit(r.Context(), f)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleGetAudit(w http.ResponseWriter, r *http.Request) {
	e, err := s.Services.Audit.GetAudit(r.Context(), pathID(r))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) handleVerifyChain(w http.ResponseWriter, r *http.Request) {
	check, err := s.Services.Audit.VerifyChain(r.Context(), r.URL.Query().Get("from"), r.URL.Query().Get("to"))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, check)
}
