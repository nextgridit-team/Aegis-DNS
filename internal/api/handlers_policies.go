package api

import (
	"net/http"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	f := app.PolicyFilter{
		Cursor:   r.URL.Query().Get("cursor"),
		Limit:    queryInt(r, "limit"),
		ClientID: r.URL.Query().Get("client_id"),
	}
	if v := r.URL.Query().Get("state"); v != "" {
		if err := f.State.UnmarshalText([]byte(v)); err != nil {
			writeProblem(w, r, app.Invalid("state", err.Error()))
			return
		}
	}
	if v := r.URL.Query().Get("source"); v != "" {
		if err := f.Source.UnmarshalText([]byte(v)); err != nil {
			writeProblem(w, r, app.Invalid("source", err.Error()))
			return
		}
	}
	if v := r.URL.Query().Get("enforcement"); v != "" {
		if err := f.Enforcement.UnmarshalText([]byte(v)); err != nil {
			writeProblem(w, r, app.Invalid("enforcement", err.Error()))
			return
		}
	}
	page, err := s.Services.Policies.ListPolicies(r.Context(), f)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	pol, err := s.Services.Policies.GetPolicy(r.Context(), pathID(r))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

// createPolicyBody is the authoring body. A ttl makes the policy temporary; durations cross
// the wire as strings (D69(c)), never as nanoseconds.
type createPolicyBody struct {
	policy.PolicySpec
	TTL        string `json:"ttl,omitempty"`
	IncidentID string `json:"incident_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	var body createPolicyBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	if body.TTL != "" {
		ttl, err := time.ParseDuration(body.TTL)
		if err != nil {
			writeProblem(w, r, app.Invalid("ttl", "must be a Go duration string such as \"30m\" or \"24h\""))
			return
		}
		pol, err := s.Services.Policies.CreateTemporary(r.Context(), policy.TempPolicySpec{
			PolicySpec: body.PolicySpec,
			TTL:        ttl,
			IncidentID: body.IncidentID,
			Reason:     body.Reason,
		})
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		w.Header().Set("Location", "/api/v1/policies/"+pol.ID)
		writeJSON(w, http.StatusCreated, pol)
		return
	}
	if body.IncidentID != "" {
		writeProblem(w, r, app.Invalid("ttl", "a permanent policy cannot carry incident_id; supply a ttl to create a temporary policy"))
		return
	}
	pol, err := s.Services.Policies.CreatePolicy(r.Context(), body.PolicySpec)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/policies/"+pol.ID)
	writeJSON(w, http.StatusCreated, pol)
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var spec policy.PolicySpec
	if err := decode(r, &spec); err != nil {
		writeProblem(w, r, err)
		return
	}
	pol, err := s.Services.Policies.UpdatePolicy(r.Context(), pathID(r), spec)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

// deletePolicyBody makes deletion an explicit act (M3.5 criterion 5). The confirm field is
// the caller saying it meant the destructive operation; a request without it is refused.
type deletePolicyBody struct {
	Confirm bool `json:"confirm"`
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	var body deletePolicyBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, app.Invalid("confirm", "send {\"confirm\": true} to delete a policy"))
		return
	}
	if !body.Confirm {
		writeProblem(w, r, app.Invalid("confirm", "set confirm=true to delete; preview the effect with POST /api/v1/policies/preview"))
		return
	}
	if err := s.Services.Policies.DeletePolicy(r.Context(), pathID(r)); err != nil {
		writeProblem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// previewBody is either a candidate policy or a request to preview deleting one. Both are
// read-scope dry runs: preview is how an agent plans a destructive change without the
// authority to make it.
type previewBody struct {
	policy.PolicySpec
	DeletePolicyID   string `json:"delete_policy_id,omitempty"`
	RevertGeneration uint64 `json:"revert_generation,omitempty"`
}

func (s *Server) handlePreviewPolicy(w http.ResponseWriter, r *http.Request) {
	var body previewBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	if body.DeletePolicyID != "" {
		diff, err := s.Services.Policies.PreviewDelete(r.Context(), body.DeletePolicyID)
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Diff policy.RuleDiff `json:"diff"`
		}{Diff: diff})
		return
	}
	if body.RevertGeneration != 0 {
		diff, err := s.Services.Policies.PreviewRevert(r.Context(), body.RevertGeneration)
		if err != nil {
			writeProblem(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Diff policy.RuleDiff `json:"diff"`
		}{Diff: diff})
		return
	}
	preview, err := s.Services.Policies.PreviewPolicy(r.Context(), body.PolicySpec)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

// policyRevertBody names the version to restore.
type policyRevertBody struct {
	Version uint32 `json:"version"`
}

// handleTestPolicy is POST /api/v1/policies/{id}/test: it asks the engine to probe the live
// rule table for this policy and returns the refreshed EnforcementStatus, Observed included.
// It is a read by declaration — it refreshes derived state and changes nothing a policy owns —
// so it needs read scope, and the probe itself lives in the service layer.
func (s *Server) handleTestPolicy(w http.ResponseWriter, r *http.Request) {
	status, err := s.Services.Policies.TestPolicy(r.Context(), pathID(r), r.URL.Query().Get("client_tag"))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleRevertPolicy(w http.ResponseWriter, r *http.Request) {
	var body policyRevertBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	pol, err := s.Services.Policies.RevertPolicy(r.Context(), policy.PolicyVersionRef{
		PolicyID: pathID(r), Version: body.Version,
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pol)
}
