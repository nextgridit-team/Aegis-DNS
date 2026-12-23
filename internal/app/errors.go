// Package app is the single service layer every face calls: the resolver's management
// surface, the REST API, the MCP server and aegisctl all reach the product through these
// methods and no other (ADR-0003, D68(a)).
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
	"strings"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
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
	// CodeRevertBlockedByPolicy is a ruleset revert refused because active stored sources would
	// compile back the very rules the rollback removes (409). The code keeps its name for callers
	// that already branch on it; blocked_by's kind says whether the source is a policy or a feed.
	CodeRevertBlockedByPolicy = "revert_blocked_by_policy"
	// CodeBusy is a retryable contention, the ErrPublishBusy class (503).
	CodeBusy = "busy"
	// CodeUnavailable is a component that cannot serve yet (503).
	CodeUnavailable = "unavailable"
	// CodeUpstream is a source or upstream that failed the operation (502).
	CodeUpstream = "upstream_failed"
	// CodeRateLimited is a caller that exceeded a per-credential intake rate (429). The
	// refusal is counted per credential and shown in the status read, so a submitter that
	// floods is visible as a counter, never as unbounded rows.
	CodeRateLimited = "rate_limited"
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
	// Blockers names the stored sources that caused a revert refusal, with the rules each
	// would restore. It is structured data an agent acts on, not prose to parse.
	Blockers []PolicyBlocker
}

// PolicyBlocker names one blocking source whose rules a refused revert would let the next
// ordinary publish restore. Kind is "policy" or "feed"; ID is the policy id or the feed id.
type PolicyBlocker struct {
	Kind  string               `json:"kind"`
	ID    string               `json:"id"`
	Name  string               `json:"name"`
	Rules []policy.BlockedRule `json:"rules"`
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

// RateLimited builds the 429-meaning refusal: the credential has spent its intake rate.
// The hint names the remedy the operator set, because the caller cannot fix this by
// retrying sooner with the same shape.
func RateLimited(detail string) *Error {
	return &Error{Code: CodeRateLimited, Detail: detail,
		Hint: "retry the same batch later; the per-credential intake rate is an " +
			"evidence_rate_per_minute setting, not a response to this record"}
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

// RevertBlocked builds the 409 refusal for a ruleset revert that active stored sources
// contradict. It names each blocking source and the rules it would restore, and the hint gives
// the remedy for the kinds present: revoke a policy, correct or unregister a feed.
func RevertBlocked(generation uint64, blockers []PolicyBlocker) *Error {
	names := make([]string, 0, len(blockers))
	hasPolicy, hasFeed := false, false
	for _, b := range blockers {
		names = append(names, fmt.Sprintf("%s %s (%s)", b.Kind, b.Name, b.ID))
		switch b.Kind {
		case "policy":
			hasPolicy = true
		case "feed":
			hasFeed = true
		}
	}
	return &Error{
		Code: CodeRevertBlockedByPolicy,
		Detail: fmt.Sprintf("revert to generation %d refused: %s would re-apply rules the "+
			"generation does not carry, so the next publish would undo the rollback",
			generation, joinClauses(names)),
		Hint:     revertRemedy(hasPolicy, hasFeed),
		Blockers: blockers,
	}
}

// revertRemedy states what makes the retry succeed, per kind. A revoked policy is gone from the
// next compile; a feed keeps re-asserting its stored entries until its source is corrected and
// synced again, or the feed itself is unregistered.
func revertRemedy(hasPolicy, hasFeed bool) string {
	const policy = "revoke each named policy with DELETE /api/v1/policies/{id}"
	const feed = "correct each named feed's source document and sync it again with " +
		"POST /api/v1/feeds/{id}/sync, or unregister the feed with DELETE /api/v1/feeds/{id}"
	switch {
	case hasPolicy && hasFeed:
		return policy + "; " + feed + "; then retry the revert. An uncorrected feed re-asserts " +
			"its rules when it next syncs, while a revoked policy cannot."
	case hasFeed:
		return feed + "; then retry the revert. An uncorrected feed re-asserts its rules when " +
			"it next syncs."
	default:
		return policy + ", then retry the revert; the next publish then cannot restore the " +
			"removed rules"
	}
}

// joinClauses renders a small list as prose for a refusal detail: "a", "a and b", "a, b and c".
func joinClauses(items []string) string {
	switch len(items) {
	case 0:
		return "no policy"
	case 1:
		return items[0]
	default:
		return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
	}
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
