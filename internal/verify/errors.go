package verify

// The failures this channel can produce, named so the caller can say which one happened.
//
// The point of the typing is the sentence the management plane writes into the policy's detail: an
// operator reading "the resolver's verification socket /run/aegis/verify.sock is unreachable: no
// such file or directory" knows what to check, while a zero-valued observation would have been a
// claim that nothing needed verifying. That is the defect this channel exists to prevent, so its
// absence is a failure with a name, not a nil.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// ErrRecordTooLarge is returned for a record the transport will not carry.
var ErrRecordTooLarge = errors.New("verify: record is larger than the transport carries")

// Fault classifies a failed request. It is a string so it reaches a log line and an error message
// unchanged.
type Fault string

const (
	// FaultUnreachable is "there is no engine to ask": the socket is absent (the resolver is not
	// running, or was configured without one), refuses the connection (a socket file with no
	// process behind it), or will not take the request (a full receive queue).
	FaultUnreachable Fault = "unreachable"
	// FaultTimeout is "the engine was asked and did not answer within the deadline".
	FaultTimeout Fault = "timeout"
	// FaultRefused is "the engine answered that it could not serve the request" — no published
	// set, or the request arrived after its deadline.
	FaultRefused Fault = "refused"
	// FaultMalformed is "the engine's answer was not a record this build can read", including an
	// action token it does not emit. It is not silently coerced to a verdict.
	FaultMalformed Fault = "malformed"
	// FaultOversized is "this build refused to send the request at all".
	FaultOversized Fault = "oversized"
)

// Error is one failed verification request. Path names the socket that was asked, so a detail built
// from Error names the unreachable engine rather than saying "the probe failed".
type Error struct {
	Fault Fault
	Path  string
	Err   error
}

func (e *Error) Error() string {
	if e.Path == "" {
		return fmt.Sprintf("verify: %s: %v", e.Fault, e.Err)
	}
	return fmt.Sprintf("verify: the resolver's verification socket %s is %s: %v", e.Path, e.Fault, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// Is reports whether err is a request failure of this fault.
func Is(err error, fault Fault) bool {
	var e *Error
	return errors.As(err, &e) && e.Fault == fault
}

// faultFor classifies a socket-level failure. A missing listener and a socket file with nothing
// behind it are the same fact to the caller — there is no engine to ask — and a full queue means
// the same thing in the other direction: the engine did not take the request. They stay distinct
// only in the wrapped error's text.
func faultFor(err error) Fault {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) {
		return FaultTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return FaultTimeout
	}
	switch {
	case errors.Is(err, syscall.ENOENT),
		errors.Is(err, syscall.ECONNREFUSED),
		errors.Is(err, syscall.EAGAIN),
		errors.Is(err, syscall.ENOBUFS),
		errors.Is(err, os.ErrNotExist):
		return FaultUnreachable
	}
	return FaultUnreachable
}
