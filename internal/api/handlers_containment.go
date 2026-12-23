package api

import (
	"net/http"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// containmentBody names the scope a containment request wants. "client" is the
// default and need not be spelled; "all" is the explicit widening choice.
type containmentBody struct {
	Scope string `json:"scope,omitempty"`
}

// handleProposeContainment is the containment's dry run: the spec a create would
// submit, derived from the finding, and its impact preview. Read scope, like every
// other preview: judging a block is weaker than making it.
func (s *Server) handleProposeContainment(w http.ResponseWriter, r *http.Request) {
	var body containmentBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	proposal, err := s.Services.Policies.ProposeContainment(r.Context(), pathID(r), body.Scope)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, proposal)
}

// containBody is one containment decision. ttl and reason are the temporary-policy
// path's own requirements; scope carries the widening choice.
type containBody struct {
	TTL    string `json:"ttl"`
	Reason string `json:"reason"`
	Scope  string `json:"scope,omitempty"`
}

// handleContainFinding creates the finding's containment: a temporary policy scoped
// to the finding's client by default. The repeat case is a 200 with the policy
// already holding the containment, not a 409 and not a second policy — one finding,
// one active containment.
func (s *Server) handleContainFinding(w http.ResponseWriter, r *http.Request) {
	var body containBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	ttl, err := time.ParseDuration(body.TTL)
	if err != nil {
		writeProblem(w, r, app.Invalid("ttl", "must be a Go duration string such as \"30m\" or \"24h\""))
		return
	}
	result, err := s.Services.Policies.ContainFinding(r.Context(), pathID(r), app.ContainmentCreate{
		TTL:    ttl,
		Reason: body.Reason,
		Scope:  body.Scope,
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/policies/"+result.Policy.ID)
	if result.Created {
		writeJSON(w, http.StatusCreated, result)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handleListFindingContainments returns every policy linked to the finding, active or
// not: the finding's half of the both-way link.
func (s *Server) handleListFindingContainments(w http.ResponseWriter, r *http.Request) {
	held, err := s.Services.Policies.FindingContainments(r.Context(), pathID(r))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, held)
}
