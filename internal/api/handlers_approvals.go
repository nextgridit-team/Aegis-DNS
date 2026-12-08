package api

import (
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// handleListApprovals pages pending and decided approvals. Expiry is applied by the service on
// this read.
func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	f := app.ApprovalFilter{
		State:  r.URL.Query().Get("state"),
		Cursor: r.URL.Query().Get("cursor"),
		Limit:  queryInt(r, "limit"),
	}
	page, err := s.Services.Approvals.ListApprovals(r.Context(), f)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// decideApprovalBody is the decision body. reason is required for a rejection, enforced by the
// service so REST and MCP share the rule.
type decideApprovalBody struct {
	Approve bool   `json:"approve"`
	Reason  string `json:"reason"`
}

// handleDecideApproval approves or rejects one pending change. A requester deciding its own
// request is a 400; a respond credential cannot reach this handler's service call (403).
func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	var body decideApprovalBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	a, err := s.Services.Approvals.DecideApproval(r.Context(), pathID(r), app.ApprovalDecision{
		Approve: body.Approve, Reason: body.Reason,
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}
