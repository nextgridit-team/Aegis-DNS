package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// problem is the RFC 9457 body. Code carries the stable service code so an agent switches on
// a token rather than an English string; detail is for a human reading the log.
type problem struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
	Code     string `json:"code"`
	Field    string `json:"field,omitempty"`
	Need     string `json:"need,omitempty"`
	Hint     string `json:"hint,omitempty"`
	// BlockedBy names the stored policies that caused a refusal when the caller can act on
	// them, with the rules each would restore. It is absent on errors that name no object.
	BlockedBy []app.PolicyBlocker `json:"blocked_by,omitempty"`
	RequestID string              `json:"request_id,omitempty"`
}

// statusOf maps a service error code to a status. This function is the only place in the
// tree that knows both vocabularies: app never imports net/http, and no handler switches on
// an error string.
func statusOf(code string) int {
	switch code {
	case app.CodeInvalidArgument:
		return http.StatusUnprocessableEntity
	case app.CodeUnauthenticated:
		return http.StatusUnauthorized
	case app.CodeForbidden:
		return http.StatusForbidden
	case app.CodeNotFound:
		return http.StatusNotFound
	case app.CodeBadRequest:
		return http.StatusBadRequest
	case app.CodeConflict, app.CodeRevertBlockedByPolicy:
		return http.StatusConflict
	case app.CodeRateLimited:
		return http.StatusTooManyRequests
	case app.CodeBusy, app.CodeUnavailable:
		return http.StatusServiceUnavailable
	case app.CodeUpstream:
		return http.StatusBadGateway
	case "method_not_allowed":
		return http.StatusMethodNotAllowed
	default:
		return http.StatusInternalServerError
	}
}

// writeProblem renders any error as problem+json. An untranslated error is a 500 with its
// text withheld from the body: the caller gets the request id and the log gets the detail.
func writeProblem(w http.ResponseWriter, r *http.Request, err error) {
	var ae *app.Error
	isApp := errors.As(err, &ae)
	p := problem{
		Title:     "request failed",
		RequestID: requestID(r),
		Instance:  r.URL.Path,
	}
	if isApp {
		p.Code = ae.Code
		p.Status = statusOf(ae.Code)
		p.Detail = ae.Detail
		p.Field = ae.Field
		p.Need = ae.Need
		p.Hint = ae.Hint
		p.BlockedBy = ae.Blockers
	} else {
		p.Code = app.CodeInternal
		p.Status = http.StatusInternalServerError
		p.Detail = "an internal error occurred; quote the request id when reporting it"
		p.Hint = "quote the request_id when reporting this; retrying the same call will not help"
		slog.Error("unhandled transport error", "error", err, "request_id", p.RequestID, "route", r.Method+" "+r.URL.Path)
	}
	p.Type = "about:blank"
	switch p.Status {
	case http.StatusUnauthorized:
		p.Title = "unauthenticated"
	case http.StatusForbidden:
		p.Title = "forbidden"
	case http.StatusNotFound:
		p.Title = "not found"
	case http.StatusUnprocessableEntity:
		p.Title = "invalid argument"
	case http.StatusBadRequest:
		p.Title = "bad request"
	case http.StatusConflict:
		p.Title = "conflict"
	case http.StatusTooManyRequests:
		p.Title = "rate limited"
	case http.StatusServiceUnavailable:
		p.Title = "unavailable"
	case http.StatusMethodNotAllowed:
		p.Title = "method not allowed"
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

// writeJSON writes a success body with an explicit status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
