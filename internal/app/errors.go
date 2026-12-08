// Package app is the single service layer every face calls: the resolver's management
// surface, the REST API, the MCP server and aegisctl all reach the product through these
// methods and no other (ADR-0003, ruling D68(a)).
//
// Rules of this package:
//
//   - No HTTP status codes. Methods return typed *Error values whose Code a transport maps;
//     a transport never branches on error text.
//   - No SQL. Repositories are interfaces declared here; internal/storage implements them.
//   - No prompts, no terminal input, no interactive bootstrap. Every operation is a
//     function of its arguments and the caller's identity.
//   - Authorization lives here, not in a transport: a method that mutates records its
//     denial in the audit chain before returning ErrForbidden, so "the agent was refused"
//     is a fact in the log rather than the absence of a success.
package app

import (
	"errors"
	"fmt"
)

// Error codes. A transport maps Code to a status; it must not reinterpret Detail.
const (
	// CodeInvalidArgument is a caller-supplied body the service refused (422).
	CodeInvalidArgument = "invalid_argument"
	// CodeUnauthenticated is a missing or invalid credential (401).
	CodeUnauthenticated = "unauthenticated"
	// CodeForbidden is a valid credential without the required scope (403).
	CodeForbidden = "forbidden"
	// CodeNotFound is an id that names nothing (404).
	CodeNotFound = "not_found"
	// CodeBadRequest is a request the service refuses on policy grounds whose shape is valid
	// and whose state is fine - a distinct principal is required, not a different value (400).
	CodeBadRequest = "bad_request"
	// CodeConflict is a state the request contradicts (409).
	CodeConflict = "conflict"
	// CodeBusy is a retryable contention, the ErrPublishBusy class (503).
	CodeBusy = "busy"
	// CodeUnavailable is a component that cannot serve yet (503).
	CodeUnavailable = "unavailable"
	// CodeUpstream is a source or upstream that failed the operation (502).
	CodeUpstream = "upstream_failed"
	// CodeInternal is a failure the caller cannot fix (500).
	CodeInternal = "internal"
)

// Error is the typed service error. Detail is safe to show a caller: it never contains a
// secret, a rule body or another principal's data.
type Error struct {
	Code   string
	Detail string
	// Field names the offending input for an invalid_argument, so a client can point at it.
	Field string
	// Need is the scope that was required for a forbidden error.
	Need string
	// Hint states what would make the call succeed, in one imperative clause (D68(b),
	// M3.5 criterion 4). Every error carries one: an agent that is refused learns the next
	// call from the refusal instead of from documentation.
	Hint string
}

func (e *Error) Error() string {
	if e.Field != "" {
		return "app: " + e.Code + " (" + e.Field + "): " + e.Detail
	}
	return "app: " + e.Code + ": " + e.Detail
}

// CodeOf reports the app error code of err, or "" when err is not an app error.
func CodeOf(err error) string {
	var ae *Error
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

// Invalid builds an invalid_argument error.
func Invalid(field, detail string) *Error {
	e := &Error{Code: CodeInvalidArgument, Field: field, Detail: detail,
		Hint: "correct the request body and retry"}
	if field != "" {
		e.Hint = "correct " + field + " and retry"
	}
	return e
}

// Invalidf builds an invalid_argument error with a formatted detail.
func Invalidf(field, format string, args ...any) *Error {
	return Invalid(field, fmt.Sprintf(format, args...))
}

// Unauthenticated builds a 401-meaning error.
func Unauthenticated(detail string) *Error {
	return &Error{Code: CodeUnauthenticated, Detail: detail,
		Hint: `send "Authorization: Bearer <token>" with a credential that has not expired or been revoked`}
}

// Forbidden builds a 403-meaning error naming the required scope.
func Forbidden(need string) *Error {
	return &Error{Code: CodeForbidden, Need: need,
		Detail: fmt.Sprintf("this credential does not carry the %q scope", need),
		Hint:   fmt.Sprintf("use a credential carrying the %q scope, or issue one via POST /api/v1/auth/tokens", need)}
}

// NotFound builds a 404-meaning error.
func NotFound(what, id string) *Error {
	return &Error{Code: CodeNotFound, Detail: fmt.Sprintf("no %s with id %q", what, id),
		Hint: "check the id and retry; GET /api/v1/capabilities lists the declared routes"}
}

// Conflict builds a 409-meaning error.
func Conflict(detail string) *Error {
	return &Error{Code: CodeConflict, Detail: detail,
		Hint: "re-read the object and retry with its current state"}
}

// BadRequest builds a 400-meaning error: the request is understood and the state allows it,
// but the caller itself must behave differently (for example, a requester cannot approve its
// own request).
func BadRequest(detail string) *Error {
	return &Error{Code: CodeBadRequest, Detail: detail,
		Hint: "have a different principal decide this request"}
}

// Busy builds a retryable 503-meaning error.
func Busy(detail string) *Error {
	return &Error{Code: CodeBusy, Detail: detail, Hint: "retry after a short backoff"}
}

// Unavailable builds a 503-meaning error for a component that cannot serve yet.
func Unavailable(detail string) *Error {
	return &Error{Code: CodeUnavailable, Detail: detail,
		Hint: "retry once GET /api/v1/health/ready reports ready"}
}

// Upstream builds a 502-meaning error for a source that failed the operation.
func Upstream(detail string) *Error {
	return &Error{Code: CodeUpstream, Detail: detail,
		Hint: "check the source URL and that it is reachable, then retry"}
}

// Internal builds a 500-meaning error.
func Internal(detail string) *Error {
	return &Error{Code: CodeInternal, Detail: detail,
		Hint: "quote the request_id when reporting this; retrying the same call will not help"}
}
