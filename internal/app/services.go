package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/auth"
	"github.com/nextgridit-team/aegis-dns/internal/config"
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
	// ListAudit pages the chain newest-first with the filter applied where the rows are, so
	// a match beyond any fetch window is reachable by construction. The filter carries every
	// field audit.list accepts; limit is the page size, not a scan window.
	ListAudit(ctx context.Context, f storage.AuditListFilter, limit int) ([]audit.Entry, error)
	GetAudit(ctx context.Context, id string) (audit.Entry, error)
	AuditRange(ctx context.Context, from, to string) ([]audit.Entry, error)
	AuditCount(ctx context.Context) (int, error)
	// AuditAnchors returns the prune anchors, oldest first. It is on this seam rather than on
	// a retention-only interface because verifying the chain needs it: a pruned chain begins
	// at an anchor, and a verifier that cannot read the anchors cannot tell a pruned chain
	// from a truncated one.
	AuditAnchors(ctx context.Context) ([]audit.Anchor, error)
}

// RetentionStore is what the retention status surface reads and what an operator-triggered
// prune would call. The scheduled prune runs in the process that owns the store, not through
// this seam.
type RetentionStore interface {
	RetentionState(ctx context.Context) (storage.RetentionState, error)
}

// QueryStore is recorded query history.
type QueryStore interface {
	// ListQueries pages the log newest-first with the filter applied where the rows are, so
	// a match beyond any fetch window is reachable by construction. The filter carries
	// every field queries.list accepts; limit is the page size, not a scan window.
	ListQueries(ctx context.Context, f storage.QueryListFilter, limit int) ([]storage.QueryRow, error)
	GetQuery(ctx context.Context, id int64) (storage.QueryRow, error)
	// QuerySamples returns the preview window's shape: recorded queries grouped by
	// (name, qtype, client) with the count each group stands for, so a preview counts
	// queries rather than groups. Truncated is true when the window held more groups than
	// the limit returned.
	QuerySamples(ctx context.Context, since time.Time, limit int) ([]storage.SampleRow, bool, error)
	// QueryStats aggregates the window in the store, so Stats is one pass over the rows
	// rather than every row on the wire (contract 1.0.63). clientID narrows the window to one
	// client in the same statement; empty means every client.
	QueryStats(ctx context.Context, f storage.QueryStatsFilter) (storage.QueryStats, error)
	// DomainClients aggregates query_log per client for one domain (contract 1.0.76), so
	// the read is one grouped statement rather than every row on the wire. The exact
	// match seeks query_log_name; the filter's Subdomains widens the match to names
	// under the domain, at label boundaries only, and a %.domain LIKE cannot seek that
	// index - its arm is a window-bounded index walk, the same cost class as QueryStats
	// over the same window. The plan is pinned by a storage test, not asserted here.
	DomainClients(ctx context.Context, f storage.DomainClientsFilter) ([]storage.ClientActivity, error)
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
	// RulesAt returns the rules a published generation carries as stored, with no
	// compile-time exclusions applied. It is the generation's own record.
	RulesAt(ctx context.Context, generation uint64) ([]policy.Rule, error)
	// RevertRulesAt returns the rules a revert to generation would publish now: the stored
	// rules minus those owned by policies that are monitor mode at read time. RevertRuleset
	// applies the same filter, so the preview diff and the published generation cannot
	// disagree about monitor rules.
	RevertRulesAt(ctx context.Context, generation uint64) ([]policy.Rule, error)
}

// Syncer fetches, parses and records one feed.
type Syncer interface {
	Sync(ctx context.Context, feed storage.Feed) (ingest.Result, error)
}

// EngineView is what the services need from a live snapshot loader: the current compiled
// set, readiness, load-error count, and the probe path. *dns.Loader satisfies it.
//
// Verify is here rather than on a wider engine type because a process that holds only the
// loader — aegisd — is exactly the process that must be able to answer "is this policy
// actually blocking" (TestPolicy, contract 1.0.63).
type EngineView interface {
	Current() *policy.CompiledSet
	Ready() bool
	LoadErrors() uint64
	PollOnce(ctx context.Context) dns.PollResult
	Status() dns.EngineStatus
	Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error)
}

// Prober is the verification seam: one live rule table, asked what it observes for a pattern.
//
// It is deliberately narrower than EngineView. In a single process the loader that answers
// queries is the prober; in the shipped two-process topology the prober is a client of the
// resolver's socket, which can answer this question and none of EngineView's others. Keeping
// them apart is what lets the management plane carry a prober without also claiming to hold a
// compiled set it does not have — aegisd must not answer readiness or generation from a guess.
type Prober interface {
	Verify(ctx context.Context, patterns []string, expected policy.Action) ([]dns.Verification, error)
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
	// Prober is the live rule table a probe asks, when this process does not hold one itself.
	// In aegisd it is a client of the resolver's verification socket; in a single-process
	// arrangement it is left nil and Engine answers. Nil for both means there is nothing to ask,
	// and TestPolicy then reports the stored status and stamps nothing.
	Prober Prober
	Auth   *auth.Manager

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

	// Findings stores the detection pass's findings. Nil means this process has no
	// findings surface: the reads answer "not configured" rather than an empty page,
	// because an empty findings page and an unbacked one are different facts.
	Findings FindingStore
	// Webhooks stores event-delivery subscriptions and their delivery records. Nil
	// means this process refuses the webhook surface rather than accepting registrations it
	// can neither match events against nor deliver; the engine wiring fails the same way.
	Webhooks WebhookStore

	// Retention is the prune state the status read reports. Nil means this process does not
	// read the retention tables, and the status carries no retention section rather than an
	// empty one.
	Retention RetentionStore
	// RetentionPolicy is the configured windows, reported verbatim so a reader sees the policy
	// the deployment runs rather than the default it might have assumed.
	RetentionPolicy RetentionPolicy

	// Detection is the detector runtime's read for the status payload. Nil means this
	// process runs no detection pass, and the status carries no detection section rather
	// than an empty one.
	Detection DetectionRuntime

	// Evidence stores the external records the intake accepts. Nil makes construction
	// fail closed: a nil store would accept records into a void, the same fail-open shape
	// the approvals and webhook stores refuse.
	Evidence EvidenceStore
	// EvidencePolicy is the intake's limits: batch size, entities per record, rate,
	// clock skew and correlation tolerance. Zero fields take the shipped defaults, and
	// the status read reports the policy in effect, defaults included.
	EvidencePolicy EvidencePolicy
	// EvidenceLimiter is the per-credential intake rate. Nil means New builds one from
	// the policy's rate, so the surface is bounded even in a wiring that forgot it.
	EvidenceLimiter *EvidenceLimiter
	// EvidenceClients resolves a submitted client entity through this deployment's
	// bindings: the same most-specific-prefix index the answer path applies, replaced
	// wholesale on reload. Nil means no address resolves and no record is stamped - the
	// honest answer for a process with no resolver config, not a silent second rule.
	EvidenceClients ClientResolver

	// MaxPageSize clamps every page. Zero means 100.
	MaxPageSize int
	// MaxTempTTL clamps a temporary policy's TTL. Zero means 24h (config.policy.max_temp_ttl).
	MaxTempTTL time.Duration
	// ApprovalTTL is how long a pending approval waits. Zero means 24h
	// (config.policy.approval_ttl).
	ApprovalTTL time.Duration
	// QueryLogDropped reports how many query-log records the ingest path shed under
	// backpressure since start. Nil means this process carries no ingest counter and
	// Stats reports zero — never a guess (contract 1.0.63).
	QueryLogDropped func() int64
	// VerifyCounters reports the probe channel's counters: requests that produced an observation,
	// requests that produced none, and answers that arrived and could not be used. All three are
	// exclusive with failure at the probe level: a probe that any answer arrived for is filed as
	// having had one, so the third counter can accompany an observation but never a failure.
	// They sit beside QueryLogDropped because all of them are counters of what did or did not
	// cross a handoff - and because "no policy was ever probed" and "no policy could be probed"
	// look identical without them. Nil means this process carries no probe channel; Stats
	// reports zero, never a guess.
	VerifyCounters func() (answered, failed, dropped int64)

	// Now is the service clock. Nil means the wall clock in UTC.
	Now func() time.Time
	// NewID mints resource ids. Nil means 128 random bits in lowercase hex.
	NewID func() string
	// CompilerVersion is provenance stamped into preview compiles.
	CompilerVersion string
	// Clients is the resolver's client vocabulary: the tags a preview compiles against and
	// the bindings a policy's client_ids resolve through. It is the identity the resolver's
	// own config file declares, not a second list maintained here, so a tag the data plane
	// answers with is exactly a tag a policy may name.
	//
	// The zero value declares nothing. Scoped requests are then refused with the flag that
	// supplies it rather than accepted and stored with no effect.
	Clients config.ClientIdentity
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
	Findings     FindingService
	Webhooks     WebhookService
	Evidence     EvidenceService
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
	if d.Webhooks == nil {
		// Same rule for webhooks: a nil store would accept subscriptions into a void.
		return nil, errors.New("app: a Webhooks store is required; a nil store would fail open")
	}
	if d.Evidence == nil {
		// Same rule for the evidence intake: a nil store would accept records into a
		// void, and a caller would be told its evidence is held when nothing is.
		return nil, errors.New("app: an Evidence store is required; a nil store would fail open")
	}
	d.EvidencePolicy = d.EvidencePolicy.withDefaults()
	if d.EvidenceLimiter == nil {
		// The rate is a bound on the intake surface, so a wiring that forgot the
		// limiter still gets one from the policy rather than an unbounded intake.
		d.EvidenceLimiter = NewEvidenceLimiter(d.EvidencePolicy.RatePerMinute)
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
		Findings:     &findingService{base: base},
		Webhooks:     &webhookService{base: base},
		Evidence:     &evidenceService{base: base},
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
