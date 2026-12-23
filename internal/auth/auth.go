// Package auth mints, verifies and revokes per-agent credentials.
//
// It is deliberately below the service layer: it knows how to turn a secret into a stored
// digest and a presented token into a token row, and it knows nothing about what a caller
// is allowed to do. Scopes are carried, never widened, and every decision about whether a
// scope may perform an operation belongs to `app`.
//
// Format. A token is opaque and self-identifying:
//
//	aeg_<prefix>_<secret>
//
// prefix is 8 lowercase base32 characters derived from random bytes and is stored in
// clear: it is the lookup key, so verification is one indexed read and one constant-time
// comparison rather than a scan over every credential. secret is 32 random bytes; only its
// SHA-256 digest with a domain separator is stored. A database read therefore cannot
// reconstruct a working credential.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Scope is an authorization level carried by a credential.
type Scope string

const (
	// ScopeRead permits every read method. A freshly issued token carries this and only
	// this.
	ScopeRead Scope = "read"
	// ScopeRespond permits temporary, expiring incident-response policies, acknowledging or
	// closing a finding, and removing a mark on an expected finding — incident response on
	// evidence the store already holds. Setting such a mark is admin: it hides behaviour. It
	// never permits permanent policy or configuration.
	ScopeRespond Scope = "respond"
	// ScopeAdmin permits every mutating method and credential management.
	ScopeAdmin Scope = "admin"
	// ScopeEvidence permits exactly the external-evidence intake. It sits outside the
	// authority ladder rather than inside it: it implies nothing — not even read — because
	// a submitter of events must be able to feed without learning what anyone queried.
	// Only admin implies it, because admin is every mutating surface; a feeder credential
	// holds evidence alone.
	ScopeEvidence Scope = "evidence"
)

// Valid reports whether s is a documented scope.
func (s Scope) Valid() bool {
	switch s {
	case ScopeRead, ScopeRespond, ScopeAdmin, ScopeEvidence:
		return true
	}
	return false
}

// ParseScope maps a wire value to a Scope.
func ParseScope(s string) (Scope, error) {
	sc := Scope(strings.ToLower(strings.TrimSpace(s)))
	if !sc.Valid() {
		return "", &Error{Code: CodeInvalid, Detail: fmt.Sprintf("unknown scope %q; expected read, respond, admin or evidence", s)}
	}
	return sc, nil
}

// ParseScopes maps a list of wire values, de-duplicated and in canonical order
// (read, respond, admin, evidence).
func ParseScopes(values []string) ([]Scope, error) {
	seen := map[Scope]bool{}
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			sc, err := ParseScope(part)
			if err != nil {
				return nil, err
			}
			seen[sc] = true
		}
	}
	return CanonicalScopes(seen), nil
}

// CanonicalScopes returns the scopes in the fixed order read, respond, admin, evidence.
// Authority only widens: admin implies respond and read (ADR-0006), and respond implies
// read, because the scope matrix lets a respond credential inspect the policies and
// queries it may act on. Evidence is not a rung of that ladder: it implies nothing and is
// implied only by admin, because admin is every mutating surface. Narrowing never
// happens here.
func CanonicalScopes(set map[Scope]bool) []Scope {
	if set[ScopeAdmin] {
		set[ScopeRead] = true
		set[ScopeRespond] = true
		set[ScopeEvidence] = true
	}
	if set[ScopeRespond] {
		set[ScopeRead] = true
	}
	out := make([]Scope, 0, 4)
	for _, s := range []Scope{ScopeRead, ScopeRespond, ScopeAdmin, ScopeEvidence} {
		if set[s] {
			out = append(out, s)
		}
	}
	return out
}

// Allows reports whether a scope set satisfies a required scope.
func Allows(scopes []Scope, need Scope) bool {
	if need == "" {
		return true
	}
	for _, s := range scopes {
		if s == need {
			return true
		}
	}
	return false
}

// TokenStore is the narrow storage seam auth needs. *storage.Store satisfies it.
type TokenStore interface {
	CreateToken(ctx context.Context, t storage.Token) (storage.Token, error)
	TokenByPrefix(ctx context.Context, prefix string) (storage.Token, error)
	TokenByID(ctx context.Context, id string) (storage.Token, error)
	ListTokens(ctx context.Context, agentID, cursor string, limit int) ([]storage.Token, error)
	RevokeToken(ctx context.Context, id string, at time.Time) error
	TouchToken(ctx context.Context, id string, at time.Time) error
	CountTokens(ctx context.Context) (int, error)
}

// Manager mints and verifies credentials. Pepper is mixed into the digest; an empty pepper
// is legal (single-host installs) but a configured one makes a stolen database insufficient
// on its own.
type Manager struct {
	store  TokenStore
	pepper string
	now    func() time.Time
}

// NewManager wires a manager. now defaults to the wall clock in UTC.
func NewManager(store TokenStore, pepper string, now func() time.Time) *Manager {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Manager{store: store, pepper: pepper, now: now}
}

// Error is a typed auth error. Faces map its Code; they never parse the message.
type Error struct {
	Code   string
	Detail string
}

// Error codes.
const (
	CodeUnauthenticated = "unauthenticated"
	CodeInvalid         = "invalid"
	CodeExpired         = "expired"
	CodeRevoked         = "revoked"
	CodeNotFound        = "not_found"
)

func (e *Error) Error() string { return "auth: " + e.Code + ": " + e.Detail }

// IssueRequest describes a credential to mint.
type IssueRequest struct {
	AgentID     string
	Scopes      []Scope
	TTL         time.Duration
	Description string
}

// Issued is a minted credential. Secret is returned exactly once.
type Issued struct {
	TokenID   string
	Secret    string
	Prefix    string
	AgentID   string
	Scopes    []Scope
	CreatedAt time.Time
	ExpiresAt time.Time
}

// IssuedSecretPrefix is the stable prefix of every credential this build mints, so a leak
// scanner can identify one.
const IssuedSecretPrefix = "aeg_"

// randomSecret and randomPrefix are variables so a test can make them deterministic.
var (
	randomSecret = func() ([]byte, error) {
		b := make([]byte, 32)
		_, err := rand.Read(b)
		return b, err
	}
	randomPrefix = func() ([]byte, error) {
		b := make([]byte, 5)
		_, err := rand.Read(b)
		return b, err
	}
)

var prefixEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Mint creates a credential, hashes it and stores the digest. The plaintext exists only in
// the returned Issued value.
//
// A caller with no scopes gets read. That is a product rule, not a default argument: a
// fresh credential can look and cannot change anything until an admin says otherwise.
func (m *Manager) Mint(ctx context.Context, req IssueRequest) (Issued, error) {
	if strings.TrimSpace(req.AgentID) == "" {
		return Issued{}, &Error{Code: CodeInvalid, Detail: "agent_id is required"}
	}
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = []Scope{ScopeRead}
	}
	scopes = CanonicalScopes(scopeSet(scopes))
	now := m.now().UTC().Truncate(time.Second)
	var expires time.Time
	if req.TTL > 0 {
		expires = now.Add(req.TTL)
	}
	rawSecret, err := randomSecret()
	if err != nil {
		return Issued{}, fmt.Errorf("auth: generate secret: %w", err)
	}
	rawPrefix, err := randomPrefix()
	if err != nil {
		return Issued{}, fmt.Errorf("auth: generate prefix: %w", err)
	}
	prefix := strings.ToLower(prefixEncoding.EncodeToString(rawPrefix))
	secret := base64.RawURLEncoding.EncodeToString(rawSecret)
	tokenID := "tok_" + prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret[:5])
	full := IssuedSecretPrefix + prefix + "_" + secret

	var expPtr *time.Time
	if !expires.IsZero() {
		expPtr = &expires
	}
	stored, err := m.store.CreateToken(ctx, storage.Token{
		ID:          tokenID,
		AgentID:     req.AgentID,
		Prefix:      prefix,
		SecretHash:  m.digest(secret),
		Scopes:      scopeStrings(scopes),
		Description: req.Description,
		CreatedAt:   now,
		ExpiresAt:   expPtr,
	})
	if err != nil {
		return Issued{}, err
	}
	return Issued{
		TokenID:   stored.ID,
		Secret:    full,
		Prefix:    prefix,
		AgentID:   stored.AgentID,
		Scopes:    scopes,
		CreatedAt: stored.CreatedAt,
		ExpiresAt: expires,
	}, nil
}

// Identity is a verified credential.
type Identity struct {
	TokenID string
	AgentID string
	Scopes  []Scope
	Expires time.Time
}

// Verify resolves a presented credential. Every failure distinguishes "this is not a
// credential" from "this credential was valid and is not now" — an operator needs the
// second to revoke the thing that leaked, and an attacker gains nothing from it.
func (m *Manager) Verify(ctx context.Context, credential string) (Identity, error) {
	if credential == "" {
		return Identity{}, &Error{Code: CodeUnauthenticated, Detail: "no bearer credential"}
	}
	prefix, secret, ok := splitToken(credential)
	if !ok {
		return Identity{}, &Error{Code: CodeUnauthenticated, Detail: "credential is not aegis-shaped"}
	}
	row, err := m.store.TokenByPrefix(ctx, prefix)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchToken) {
			return Identity{}, &Error{Code: CodeUnauthenticated, Detail: "unknown credential"}
		}
		return Identity{}, err
	}
	want := m.digest(secret)
	if subtle.ConstantTimeCompare([]byte(want), []byte(row.SecretHash)) != 1 {
		return Identity{}, &Error{Code: CodeUnauthenticated, Detail: "credential does not match"}
	}
	now := m.now().UTC()
	if row.Revoked() {
		return Identity{}, &Error{Code: CodeRevoked, Detail: "credential revoked at " + row.RevokedAt.UTC().Format(time.RFC3339)}
	}
	if row.Expired(now) {
		return Identity{}, &Error{Code: CodeExpired, Detail: "credential expired at " + row.ExpiresAt.UTC().Format(time.RFC3339)}
	}
	scopes, err := ParseScopes(row.Scopes)
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		TokenID: row.ID,
		AgentID: row.AgentID,
		Scopes:  scopes,
		Expires: deref(row.ExpiresAt),
	}, nil
}

// Revoke invalidates a credential. It is idempotent from the caller's point of view: an
// already-revoked token is a no-op.
func (m *Manager) Revoke(ctx context.Context, tokenID string) error {
	return m.store.RevokeToken(ctx, tokenID, m.now().UTC())
}

// Touch records a successful use.
func (m *Manager) Touch(ctx context.Context, tokenID string) {
	_ = m.store.TouchToken(ctx, tokenID, m.now().UTC())
}

// Count reports how many credentials exist: zero is the bootstrap condition.
func (m *Manager) Count(ctx context.Context) (int, error) { return m.store.CountTokens(ctx) }

// List pages credential metadata.
func (m *Manager) List(ctx context.Context, agentID, cursor string, limit int) ([]storage.Token, error) {
	return m.store.ListTokens(ctx, agentID, cursor, limit)
}

// ByID reads one credential's metadata.
func (m *Manager) ByID(ctx context.Context, id string) (storage.Token, error) {
	return m.store.TokenByID(ctx, id)
}

// Hash exposes the digest for a stored-value comparison test. It is not a way to recover a
// secret: the digest is one-way and salted by the same pepper Verify uses.
func (m *Manager) digest(secret string) string {
	sum := sha256.Sum256([]byte("aegis-token-v1\x00" + m.pepper + "\x00" + secret))
	return hex.EncodeToString(sum[:])
}

func splitToken(credential string) (prefix, secret string, ok bool) {
	if !strings.HasPrefix(credential, IssuedSecretPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(credential, IssuedSecretPrefix)
	i := strings.IndexByte(rest, '_')
	if i <= 0 || i == len(rest)-1 {
		return "", "", false
	}
	prefix = rest[:i]
	secret = rest[i+1:]
	if len(prefix) < 6 || len(secret) < 16 {
		return "", "", false
	}
	return prefix, secret, true
}

func scopeSet(scopes []Scope) map[Scope]bool {
	set := map[Scope]bool{}
	for _, s := range scopes {
		set[s] = true
	}
	return set
}

func scopeStrings(scopes []Scope) []string {
	out := make([]string, len(scopes))
	for i, s := range scopes {
		out[i] = string(s)
	}
	return out
}

func deref(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
