package app

import (
	"context"
	"errors"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// AuthService issues and verifies per-agent credentials and answers authorization
// questions. It never decides what a policy may contain.
type AuthService interface {
	// Authenticate [scope: none] resolves a bearer credential to a Principal. It is the
	// only method callable without an established Principal and is used by both the HTTP
	// middleware and the MCP transport hook.
	Authenticate(ctx context.Context, credential string) (Principal, error)
	// Authorize [scope: none] checks a Principal against a required scope and returns a
	// typed error the transport maps to 403 without leaking policy content.
	Authorize(ctx context.Context, p Principal, need Scope) error
	// IssueToken [mutate] [scope: admin] mints a credential. A fresh token carries read
	// unless more is explicitly requested. Bootstrap (no credential exists yet) is the one
	// path that can mint an admin without an existing admin.
	IssueToken(ctx context.Context, req TokenRequest) (TokenIssued, error)
	// RevokeToken [mutate] [scope: admin] invalidates a credential immediately. A token may
	// also revoke itself.
	RevokeToken(ctx context.Context, tokenID string) error
	// ListTokens [read] [scope: admin] pages token metadata, never secrets.
	ListTokens(ctx context.Context, f TokenFilter) (TokenPage, error)
}

// TokenRequest describes a credential to mint.
type TokenRequest struct {
	AgentID     string        `json:"agent_id"`
	Scopes      []Scope       `json:"scopes"`
	TTL         time.Duration `json:"ttl"`
	Description string        `json:"description"`
	ApprovalID  string        `json:"approval_id,omitempty"`
}

// TokenIssued is returned once, at creation.
type TokenIssued struct {
	TokenID   string     `json:"token_id"`
	Secret    string     `json:"secret"`
	AgentID   string     `json:"agent_id"`
	Scopes    []Scope    `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// TokenInfo is credential metadata without the secret.
type TokenInfo struct {
	TokenID     string     `json:"token_id"`
	AgentID     string     `json:"agent_id"`
	Scopes      []Scope    `json:"scopes"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	Revoked     bool       `json:"revoked"`
	Description string     `json:"description,omitempty"`
}

// TokenFilter narrows a token listing.
type TokenFilter struct {
	AgentID string `json:"agent_id,omitempty"`
	Cursor  string `json:"cursor,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

// TokenPage is one page of token metadata.
type TokenPage struct {
	Tokens []TokenInfo `json:"tokens"`
	Next   string      `json:"next,omitempty"`
}

type authService struct{ base }

// Authenticate resolves a credential. It touches the token's last-used stamp only after a
// successful verification, so a failed attempt changes nothing.
func (s *authService) Authenticate(ctx context.Context, credential string) (Principal, error) {
	if credential == "" {
		return Principal{}, Unauthenticated("no bearer credential")
	}
	id, err := s.deps.Auth.Verify(ctx, credential)
	if err != nil {
		var ae *auth.Error
		if errors.As(err, &ae) {
			return Principal{}, Unauthenticated(ae.Detail)
		}
		return Principal{}, Internal(err.Error())
	}
	s.deps.Auth.Touch(ctx, id.TokenID)
	p := Principal{
		AgentID:   id.AgentID,
		TokenID:   id.TokenID,
		Scopes:    id.Scopes,
		Expires:   id.Expires,
		Transport: transportOf(ctx),
	}
	if ip, ok := remoteIP(ctx); ok {
		p.RemoteIP = ip
	}
	return p, nil
}

// Authorize checks a principal against a required scope. A failure is audited as a denial
// when the caller is identifiable: an authenticated agent that asks for something it cannot
// have is exactly the event the log exists to retain.
func (s *authService) Authorize(ctx context.Context, p Principal, need Scope) error {
	if p.HasScope(need) {
		return nil
	}
	_, _ = s.record(ctx, p, op{action: "authorize", objectType: "scope", objectID: string(need), need: need},
		audit.OutcomeDenied, "credential lacks the required scope")
	return Forbidden(string(need))
}

// IssueToken mints a credential. Normal issue requires admin; the bootstrap path is the
// only exception and it exists exactly once, while no credential exists at all.
func (s *authService) IssueToken(ctx context.Context, req TokenRequest) (TokenIssued, error) {
	scopes, err := auth.ParseScopes(scopesToStrings(req.Scopes))
	if err != nil {
		return TokenIssued{}, Invalid("scopes", err.Error())
	}
	if req.AgentID == "" {
		return TokenIssued{}, Invalid("agent_id", "agent_id is required")
	}

	p, havePrincipal := PrincipalFrom(ctx)
	bootstrap := false
	if !havePrincipal {
		count, err := s.deps.Tokens.CountTokens(ctx)
		if err != nil {
			return TokenIssued{}, Internal(err.Error())
		}
		if count > 0 {
			return TokenIssued{}, Unauthenticated("a credential is required to issue another credential")
		}
		if s.deps.BootstrapLocalOnly {
			if ip, ok := remoteIP(ctx); !ok || !ip.IsLoopback() {
				return TokenIssued{}, Unauthenticated("bootstrap is allowed only from loopback while no credential exists")
			}
		}
		bootstrap = true
		// The bootstrap principal exists only for the audit entry: it holds no credential.
		p = Principal{AgentID: "bootstrap", Transport: transportOf(ctx), RemoteIP: remoteIPOrZero(ctx)}
	} else if !p.HasScope(ScopeAdmin) {
		_, _ = s.record(ctx, p, op{action: "token.issue", objectType: "token", objectID: req.AgentID, need: ScopeAdmin},
			audit.OutcomeDenied, "credential lacks the required scope")
		return TokenIssued{}, Forbidden(string(ScopeAdmin))
	}

	issued, err := s.deps.Auth.Mint(ctx, auth.IssueRequest{
		AgentID:     req.AgentID,
		Scopes:      scopes,
		TTL:         req.TTL,
		Description: req.Description,
	})
	if err != nil {
		_, _ = s.record(ctx, p, op{action: "token.issue", objectType: "token", objectID: req.AgentID, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return TokenIssued{}, Internal(err.Error())
	}
	out := TokenIssued{
		TokenID: issued.TokenID,
		Secret:  issued.Secret,
		AgentID: issued.AgentID,
		Scopes:  issued.Scopes,
	}
	if !issued.ExpiresAt.IsZero() {
		t := issued.ExpiresAt
		out.ExpiresAt = &t
	}
	reason := ""
	if bootstrap {
		reason = "bootstrap: no credential existed"
	}
	if err := s.auditResult(ctx, p, op{action: "token.issue", objectType: "token", objectID: issued.TokenID, need: ScopeAdmin},
		audit.OutcomeAllowed, reason); err != nil {
		return TokenIssued{}, err
	}
	return out, nil
}

// RevokeToken invalidates a credential. A token may revoke itself without admin: that is
// how an agent gives up its own authority, and refusing it would be a worse default.
func (s *authService) RevokeToken(ctx context.Context, tokenID string) error {
	p, ok := PrincipalFrom(ctx)
	if !ok {
		return Unauthenticated("a credential is required to revoke a credential")
	}
	self := p.TokenID != "" && p.TokenID == tokenID
	if !p.HasScope(ScopeAdmin) && !self {
		_, _ = s.record(ctx, p, op{action: "token.revoke", objectType: "token", objectID: tokenID, need: ScopeAdmin},
			audit.OutcomeDenied, "credential lacks the required scope")
		return Forbidden(string(ScopeAdmin))
	}
	if err := s.deps.Auth.Revoke(ctx, tokenID); err != nil {
		if errors.Is(err, storage.ErrNoSuchToken) {
			return NotFound("token", tokenID)
		}
		return Internal(err.Error())
	}
	return s.auditResult(ctx, p, op{action: "token.revoke", objectType: "token", objectID: tokenID, need: ScopeAdmin},
		audit.OutcomeAllowed, "")
}

// ListTokens pages credential metadata.
func (s *authService) ListTokens(ctx context.Context, f TokenFilter) (TokenPage, error) {
	if _, err := s.authorize(ctx, op{action: "token.list", objectType: "token", need: ScopeAdmin}); err != nil {
		return TokenPage{}, err
	}
	rows, err := s.deps.Tokens.ListTokens(ctx, f.AgentID, f.Cursor, s.limit(f.Limit)+1)
	if err != nil {
		return TokenPage{}, Internal(err.Error())
	}
	page := TokenPage{Tokens: []TokenInfo{}}
	for i, t := range rows {
		if i == s.limit(f.Limit) {
			page.Next = rows[i-1].ID
			break
		}
		scopes, _ := auth.ParseScopes(t.Scopes)
		info := TokenInfo{
			TokenID:     t.ID,
			AgentID:     t.AgentID,
			Scopes:      scopes,
			CreatedAt:   t.CreatedAt,
			Revoked:     t.Revoked(),
			Description: t.Description,
		}
		info.ExpiresAt = t.ExpiresAt
		info.LastUsedAt = t.LastUsedAt
		page.Tokens = append(page.Tokens, info)
	}
	return page, nil
}

func scopesToStrings(scopes []Scope) []string {
	out := make([]string, len(scopes))
	for i, s := range scopes {
		out[i] = string(s)
	}
	return out
}
