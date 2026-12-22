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

// handleStats is GET /api/v1/stats: the window, the counts, the blocked names, and the
// telemetry the ingest path shed. Aggregation lives in app.QueryService.Stats, so this
// handler decodes bounds and encodes the answer and does nothing else (MCP reads the same
// method, so the two faces cannot disagree).
//
// An unknown query parameter is ignored here, and on every other route in this API: a query
// string is a loose bag of hints, not a schema, and a parameter this build does not know is a
// caller's surplus rather than a caller's mistake. `until` is the case that shows it: it is the
// old name of `to`, so `?until=...` is decoded by nobody and the answer comes back over the
// default window, not an error. The MCP face is the other way round — its arguments are a
// declared schema, args is strict, and queries.stats tells a caller who sends `until` that the
// field is `to`. That difference is the convention, not an oversight: tolerant where the input
// is a bag of hints, strict where the input is a document. Neither face accepts `until` as a
// synonym for `to`, so no caller ever gets two names for one filter.
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	f := app.StatsFilter{ClientID: r.URL.Query().Get("client_id"), ClientTag: r.URL.Query().Get("client_tag")}
	if v := r.URL.Query().Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			writeProblem(w, r, app.Invalid("window", "must be a Go duration such as 15m or 1h"))
			return
		}
		f.Window = d
	}
	for _, b := range []struct {
		name string
		into *time.Time
	}{{"from", &f.From}, {"to", &f.To}} {
		if v := r.URL.Query().Get(b.name); v != "" {
			ts, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeProblem(w, r, app.Invalid(b.name, "must be RFC 3339"))
				return
			}
			*b.into = ts
		}
	}
	stats, err := s.Services.Queries.Stats(r.Context(), f)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// handleDomainClients is GET /api/v1/domains/{domain}/clients: which clients contacted the
// domain inside the window, newest activity first. The aggregation lives in
// app.QueryService.DomainClients, so this handler decodes the path parameter and the two
// query parameters and encodes the answer and does nothing else — MCP reads the same method,
// so the two faces cannot disagree.
//
// The domain is normalized and validated in the service layer, so a path parameter this
// handler never inspects cannot smuggle a second spelling into the answer. An unknown query
// parameter is ignored here as on every other route (a query string is a bag of hints);
// `subdomains` is true only when spelled true, and any other spelling counts as false. A
// syntactically impossible domain is a 422 naming the field, not a 404: the domain is a
// filter, not a resource, and "no traffic" is a 200 with an empty list.
func (s *Server) handleDomainClients(w http.ResponseWriter, r *http.Request) {
	f := app.DomainClientsFilter{Domain: r.PathValue("domain")}
	if v := r.URL.Query().Get("subdomains"); v == "true" {
		f.Subdomains = true
	}
	if v := r.URL.Query().Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			writeProblem(w, r, app.Invalid("window", "must be a Go duration such as 15m or 1h"))
			return
		}
		f.Window = d
	}
	answer, err := s.Services.Queries.DomainClients(r.Context(), f)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, answer)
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
