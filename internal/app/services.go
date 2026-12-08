package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// The repository seams. The services speak these interfaces; *storage.Store satisfies them,
// and M6's PostgreSQL backend is another implementation behind the same seam (ADR-0004).
type FeedStore interface {
	ListFeeds(ctx context.Context) ([]storage.Feed, error)
	GetFeed(ctx context.Context, id int64) (storage.Feed, error)
	CreateFeed(ctx context.Context, n storage.NewFeed) (storage.Feed, error)
	DeleteFeed(ctx context.Context, id int64) error
	LastSuccessfulSync(ctx context.Context, feedID int64) (storage.SyncRecord, error)
	LastSync(ctx context.Context, feedID int64) (storage.SyncRecord, error)
}

// PolicyStore is the authoring repository.
type PolicyStore interface {
	CreatePolicy(ctx context.Context, p storage.PolicyRow) (storage.PolicyRow, error)
	GetPolicy(ctx context.Context, id string) (storage.PolicyRow, error)
	ListPolicies(ctx context.Context, state, cursor string, limit int) ([]storage.PolicyRow, error)
	UpdatePolicy(ctx context.Context, p storage.PolicyRow) (storage.PolicyRow, error)
	RevokePolicy(ctx context.Context, p storage.PolicyRow) (storage.PolicyRow, error)
	PolicyVersion(ctx context.Context, policyID string, version int64) (storage.PolicyVersionRow, error)
	SetEnforcement(ctx context.Context, id, state string, generation uint64, at time.Time, detail string) error
	SetPolicyState(ctx context.Context, id, state string) error
	ActivePolicies(ctx context.Context) ([]storage.PolicyRow, error)
}

// ApprovalStore is the human-decision repository.
type ApprovalStore interface {
	CreateApproval(ctx context.Context, a storage.ApprovalRow) error
	GetApproval(ctx context.Context, id string) (storage.ApprovalRow, error)
	ListApprovals(ctx context.Context, state, cursor string, limit int) ([]storage.ApprovalRow, error)
	DecideApproval(ctx context.Context, id, state, decidedBy string, decidedAt time.Time, reason string) (bool, error)
	ExpireApprovals(ctx context.Context, now time.Time) ([]string, error)
}

// AuditStore is the append-only chain repository.
type AuditStore interface {
	AppendAudit(ctx context.Context, e audit.Entry) (audit.Entry, error)
	ListAudit(ctx context.Context, cursor string, limit int) ([]audit.Entry, error)
	GetAudit(ctx context.Context, id string) (audit.Entry, error)
	AuditRange(ctx context.Context, from, to string) ([]audit.Entry, error)
	AuditCount(ctx context.Context) (int, error)
}

// QueryStore is recorded query history.
type QueryStore interface {
	ListQueries(ctx context.Context, cursor string, limit int) ([]storage.QueryRow, error)
	GetQuery(ctx context.Context, id int64) (storage.QueryRow, error)
	QuerySamples(ctx context.Context, since time.Time, limit int) ([]storage.QueryRow, error)
}

// TokenStore is the credential repository.
type TokenStore = auth.TokenStore

// SystemStore is the small surface readiness needs.
type SystemStore interface {
	SchemaVersion(ctx context.Context) (int64, error)
	Ping(ctx context.Context) error
	Writable(ctx context.Context) error
	CountTokens(ctx context.Context) (int, error)
}

// Publisher is the compile/publish seam. internal/ingest implements it.
type Publisher interface {
	Compile(ctx context.Context) (ingest.CompileResult, error)
	RevertRuleset(ctx context.Context, generation uint64) (ingest.CompileResult, error)
	Generation(ctx context.Context, generation uint64) (ingest.GenerationInfo, error)
	LatestGeneration(ctx context.Context) (ingest.GenerationInfo, error)
	// RulesAt returns the rules a published generation carries, for dry runs that must show
	// the diff a revert would apply without publishing anything.
	RulesAt(ctx context.Context, generation uint64) ([]policy.Rule, error)
}

// Syncer fetches, parses and records one feed.
type Syncer interface {
	Sync(ctx context.Context, feed storage.Feed) (ingest.Result, error)
}

// EngineView is what the services need from a live snapshot loader: the current compiled
// set, readiness, and load-error count. *dns.Loader satisfies it.
type EngineView interface {
	Current() *policy.CompiledSet
	Ready() bool
	LoadErrors() uint64
	PollOnce(ctx context.Context) dns.PollResult
	Status() dns.EngineStatus
}

// Deps is the wiring aegisd supplies. Every field is a seam, not a concrete dependency of
// the service methods.
type Deps struct {
	Feeds     FeedStore
	Policies  PolicyStore
	Audit     AuditStore
	Queries   QueryStore
	Tokens    TokenStore
	System    SystemStore
	Publisher Publisher
	Syncer    Syncer
	Engine    EngineView
	Auth      *auth.Manager

	// Bus is the event bus transports deliver from. Nil means this process has no event
	// delivery and ListEvents answers an empty page; readiness, not a read, is where a
	// missing component belongs.
	Bus *events.Bus
	// Idempotency stores retry-safe mutation results. Nil means keys are accepted but not
	// replayed, which is a wiring defect in production and convenient in a narrow test.
	Idempotency IdempotencyStore
	// Approvals stores human decisions for gated mutations. Nil makes every approval path
	// fail closed rather than silently activating.
	Approvals ApprovalStore

	// MaxPageSize clamps every page. Zero means 100.
	MaxPageSize int
	// MaxTempTTL clamps a temporary policy's TTL. Zero means 24h (config.policy.max_temp_ttl).
	MaxTempTTL time.Duration
	// ApprovalTTL is how long a pending approval waits. Zero means 24h
	// (config.policy.approval_ttl).
	ApprovalTTL time.Duration
	// Now is the service clock. Nil means the wall clock in UTC.
	Now func() time.Time
	// NewID mints resource ids. Nil means 128 random bits in lowercase hex.
	NewID func() string
	// CompilerVersion is provenance stamped into preview compiles.
	CompilerVersion string
	// ClientTags is the tag universe a preview compiles against.
	ClientTags []string
	// BootstrapLocalOnly refuses an unauthenticated bootstrap call whose remote address is
	// not loopback. It defaults to true.
	BootstrapLocalOnly bool
}

// ApprovalService is the human-decision half of the policy surface, exposed as its own
// Services member so MCP parity is one tool per method like every other operation.
type ApprovalService interface {
	// ListApprovals [read] [scope: read] pages pending and decided approvals.
	ListApprovals(ctx context.Context, f ApprovalFilter) (ApprovalPage, error)
	// DecideApproval [mutate] [scope: admin] approves or rejects a pending change. The decider
	// must be a different principal from the requester.
	DecideApproval(ctx context.Context, id string, d ApprovalDecision) (Approval, error)
}

// Services is the single injection point. REST, MCP, aegisctl and the web UI hold exactly
// one of these and contain no logic beyond decode -> call -> encode.
type Services struct {
	Queries      QueryService
	Policies     PolicyService
	Intelligence IntelligenceService
	Audit        AuditService
	Auth         AuthService
	Health       HealthService
	Events       EventsService
	Idempotency  IdempotencyService
	Approvals    ApprovalService
}

// New wires the services.
func New(d Deps) (*Services, error) {
	if d.Now == nil {
		d.Now = func() time.Time { return time.Now().UTC() }
	}
	if d.NewID == nil {
		d.NewID = randomID
	}
	if d.MaxPageSize <= 0 {
		d.MaxPageSize = 100
	}
	if d.Approvals == nil {
		// Fail closed at construction: a nil approval store silently kept the immediate
		// create path, which is a gate that does not bind. Make the wiring mistake a startup
		// error instead.
		return nil, errors.New("app: an Approvals store is required; a nil store would fail open")
	}
	if d.MaxTempTTL <= 0 {
		d.MaxTempTTL = 24 * time.Hour
	}
	if d.ApprovalTTL <= 0 {
		d.ApprovalTTL = 24 * time.Hour
	}
	if d.CompilerVersion == "" {
		d.CompilerVersion = "0.1.0"
	}
	base := base{deps: d}
	policies := &policyService{base: base}
	return &Services{
		Queries:      &queryService{base: base},
		Policies:     policies,
		Approvals:    policies,
		Intelligence: &intelligenceService{base: base},
		Audit:        &auditService{base: base},
		Auth:         &authService{base: base},
		Health:       &healthService{base: base},
		Events:       &eventsService{base: base},
		Idempotency:  &idempotencyService{base: base},
	}, nil
}

// base is the shared dependency holder. It is embedded by every service, so a new service
// needs no constructor change.
type base struct{ deps Deps }

// now returns the service clock.
func (b base) now() time.Time { return b.deps.Now().UTC() }

// limit clamps a caller-supplied page size.
func (b base) limit(n int) int {
	if n <= 0 {
		return 50
	}
	if n > b.deps.MaxPageSize {
		return b.deps.MaxPageSize
	}
	return n
}

func (b base) id(prefix string) string { return prefix + "_" + b.deps.NewID() }

func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A failure here is a broken host, not a request: fall back to the clock so the
		// service still answers, and let the audit id remain unique enough to sort.
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b[:])
}

var _ = context.Background
