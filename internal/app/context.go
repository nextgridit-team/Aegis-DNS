package app

import (
	"context"
	"net/netip"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/auth"
)

// Scope is an authorization level carried by a per-agent credential.
type Scope = auth.Scope

const (
	// ScopeRead permits all read methods. It is the default for a new token.
	ScopeRead Scope = auth.ScopeRead
	// ScopeRespond permits temporary, expiring incident-response policies,
	// acknowledging or closing a finding, and removing a mark on an expected one.
	ScopeRespond Scope = auth.ScopeRespond
	// ScopeAdmin permits every mutating method, including credential management.
	ScopeAdmin Scope = auth.ScopeAdmin
	// ScopeEvidence permits exactly the external-evidence intake. It sits outside the
	// authority ladder: it implies nothing - not even read - because a submitter of
	// events must be able to feed without learning what anyone queried.
	ScopeEvidence Scope = auth.ScopeEvidence
)

// Principal is the authenticated caller. On HTTP it is derived from a bearer token by the
// middleware; on STDIO it is the process owner. It is the only identity the services accept,
// and it is carried in the context so the contract's method signatures stay the ones M4's
// tool registry maps 1:1.
type Principal struct {
	AgentID   string     `json:"agent_id"`
	TokenID   string     `json:"token_id"`
	Scopes    []Scope    `json:"scopes"`
	Expires   time.Time  `json:"expires,omitempty"`
	RemoteIP  netip.Addr `json:"remote_ip,omitempty"`
	Transport string     `json:"transport"`
}

// CallInfo is the transport-level fact an audit entry needs and a principal does not
// carry: which route the call arrived on. The middleware sets it per request.
type CallInfo struct {
	Route  string
	Method string
}

type principalKey struct{}
type callKey struct{}
type transportKey struct{}
type remoteKey struct{}

// WithPrincipal returns a context carrying the caller identity.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the caller identity, if one was set.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// WithCall returns a context carrying the route facts for audit.
func WithCall(ctx context.Context, c CallInfo) context.Context {
	return context.WithValue(ctx, callKey{}, c)
}

// CallFrom returns the route facts, if a transport set them.
func CallFrom(ctx context.Context) CallInfo {
	c, _ := ctx.Value(callKey{}).(CallInfo)
	return c
}

// HasScope reports whether the principal carries need. admin implies read and respond
// because auth.CanonicalScopes expands it at issue time.
func (p Principal) HasScope(need Scope) bool { return auth.Allows(p.Scopes, need) }

// WithTransport records which face a request arrived through, before a credential is
// verified, so the principal and its audit entries can name it.
func WithTransport(ctx context.Context, transport string) context.Context {
	return context.WithValue(ctx, transportKey{}, transport)
}

// WithRemoteIP records the caller's address for the audit entry.
func WithRemoteIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, remoteKey{}, ip)
}

func transportOf(ctx context.Context) string {
	if t, ok := ctx.Value(transportKey{}).(string); ok && t != "" {
		return t
	}
	return "system"
}

func remoteIP(ctx context.Context) (netip.Addr, bool) {
	ip, ok := ctx.Value(remoteKey{}).(netip.Addr)
	return ip, ok && ip.IsValid()
}

func remoteIPOrZero(ctx context.Context) netip.Addr {
	ip, _ := remoteIP(ctx)
	return ip
}

// RemoteIPFrom reports the peer address the transport observed for this call, and whether one
// was observed at all. A transport that has no peer (stdio) and one whose listener could not be
// parsed both report false: absence is an answer, not an address.
func RemoteIPFrom(ctx context.Context) (netip.Addr, bool) { return remoteIP(ctx) }
