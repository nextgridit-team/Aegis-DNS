package api

import (
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// evidenceBody is the intake body: one submitter's batch, one request.
type evidenceBody struct {
	Records []app.EvidenceRecord `json:"records"`
}

// handleSubmitEvidence is the intake. The response is one verdict per record, because a
// batch is the unit the caller retries, not the unit the service judges: a record another
// submitter mis-authored is data the response carries, not a status the whole request
// takes. Only the whole-basket refusals - an empty or oversized batch, a spent rate - are
// problems; the per-record outcomes never are.
func (s *Server) handleSubmitEvidence(w http.ResponseWriter, r *http.Request) {
	var body evidenceBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	result, err := s.Services.Evidence.SubmitEvidence(r.Context(), body.Records)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
