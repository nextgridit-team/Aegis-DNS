package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// IntelligenceService owns feed registration, synchronization and publishing.
type IntelligenceService interface {
	// ListFeeds [read] [scope: read] pages registered feeds with freshness.
	ListFeeds(ctx context.Context, f FeedFilter) (FeedPage, error)
	// GetFeed [read] [scope: read] returns one feed.
	GetFeed(ctx context.Context, id string) (Feed, error)
	// CreateFeed [mutate] [scope: admin] registers a feed.
	CreateFeed(ctx context.Context, spec FeedSpec) (Feed, error)
	// DeleteFeed [mutate] [scope: admin] unregisters a feed.
	DeleteFeed(ctx context.Context, id string) error
	// SyncFeed [mutate] [scope: admin] fetches, normalizes and records one feed now.
	SyncFeed(ctx context.Context, id string) (SyncReport, error)
	// SyncAll [mutate] [scope: admin] syncs every enabled feed.
	SyncAll(ctx context.Context) (SyncAllReport, error)
	// Publish [mutate] [scope: admin] compiles stored rules and publishes a generation.
	Publish(ctx context.Context) (PublishResult, error)
	// PublishStatus [read] [scope: read] reports the generation on disk and what the
	// management loader can see.
	PublishStatus(ctx context.Context) (PublishStatus, error)
}

// Feed is one registered source as the API renders it.
type Feed struct {
	ID           string        `json:"id"`
	Name         string        `json:"name"`
	URL          string        `json:"url"`
	Dialect      string        `json:"dialect"`
	Category     string        `json:"category"`
	Enabled      bool          `json:"enabled"`
	RefreshEvery time.Duration `json:"refresh_every"`
	License      string        `json:"license"`
	TermsURL     string        `json:"terms_url,omitempty"`
	AckBy        string        `json:"ack_by"`
	AckAt        *time.Time    `json:"ack_at,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	// Freshness is derived from the last successful sync, never from a publisher field.
	Freshness string     `json:"freshness"`
	LastSync  *time.Time `json:"last_sync_at,omitempty"`
	Entries   int        `json:"entries"`
}

// FeedSpec is the authoring body for a feed. The licence fields are mandatory for any
// remote URL: a feed that cannot name its terms and an acknowledger is refused.
//
// Enabled is accepted so a caller can say "yes, sync it", which is what registration always
// does. This build cannot pause a feed - there is no route that would resume one - so a spec
// asking for a paused feed is refused rather than stored as an enabled one.
type FeedSpec struct {
	Name         string        `json:"name"`
	URL          string        `json:"url"`
	Dialect      string        `json:"dialect"`
	Category     string        `json:"category"`
	Enabled      *bool         `json:"enabled,omitempty"`
	RefreshEvery time.Duration `json:"refresh_every"`
	License      string        `json:"license"`
	TermsURL     string        `json:"terms_url"`
	AckBy        string        `json:"ack_by"`
	AckAt        time.Time     `json:"ack_at,omitempty"`
}

// FeedFilter narrows a feed listing.
type FeedFilter struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	Category string `json:"category,omitempty"`
	Cursor   string `json:"cursor,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

// FeedPage is one page of feeds.
type FeedPage struct {
	Feeds []Feed `json:"feeds"`
	Next  string `json:"next,omitempty"`
}

// SyncReport is one feed's sync outcome.
type SyncReport struct {
	FeedID         string `json:"feed_id"`
	FeedName       string `json:"feed_name"`
	Outcome        string `json:"outcome"`
	SyncID         int64  `json:"sync_id"`
	EntriesWritten int    `json:"entries_written"`
	EntriesDeleted int    `json:"entries_deleted"`
	EntryCount     int    `json:"entry_count"`
	DropCount      uint64 `json:"drop_count"`
	Detail         string `json:"detail,omitempty"`
}

// SyncAllReport is every enabled feed's outcome.
type SyncAllReport struct {
	Reports []SyncReport `json:"reports"`
	OK      int          `json:"ok"`
	Failed  int          `json:"failed"`
}

// PublishResult reports what a compile did.
type PublishResult struct {
	Generation  uint64      `json:"generation"`
	Rules       int         `json:"rules"`
	ContentHash policy.Hash `json:"content_hash,omitempty"`
	Unchanged   bool        `json:"unchanged"`
	Refused     string      `json:"refused,omitempty"`
	Repaired    bool        `json:"repaired,omitempty"`
}

// PublishStatus is the current generation and the management loader's view.
type PublishStatus struct {
	Generation  uint64           `json:"generation"`
	Rules       int              `json:"rules"`
	ContentHash policy.Hash      `json:"content_hash,omitempty"`
	WrittenAt   string           `json:"written_at,omitempty"`
	Compiler    string           `json:"compiler,omitempty"`
	Engine      dns.EngineStatus `json:"engine"`
	StaleFeeds  []string         `json:"stale_feeds,omitempty"`
	// Enforcement is the per-policy state machine (accepted, loaded_by_engine,
	// verified_blocking, failed) with the generation each state refers to. An agent reads
	// this to tell "stored" from "the engine has it" without guessing.
	Enforcement       []PolicyEnforcement `json:"enforcement"`
	EnforcementStates map[string]int      `json:"enforcement_states"`
	// Retention is the prune policy in effect and what the last pass did. Absent when this
	// process does not read the retention tables.
	Retention *RetentionStatus `json:"retention,omitempty"`
	// Detection is the detector runtime's picture: the configuration in effect, how far
	// behind the present the pass's cursor is, what the last pass did, and each
	// detector's bounded state and faults. Absent when this process runs no detection.
	Detection *detection.Status `json:"detection,omitempty"`
	// Evidence is the intake's picture: the policy in effect and the rate refusals this
	// process has counted. It is always present - the intake is a required component -
	// so a reader can tell "no refusals" from "no intake".
	Evidence *EvidenceStatus `json:"evidence"`
}

// PolicyEnforcement is one policy's derived enforcement state.
type PolicyEnforcement struct {
	PolicyID   string `json:"policy_id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Generation uint64 `json:"generation"`
	Detail     string `json:"detail,omitempty"`
}

type intelligenceService struct{ base }

func (s *intelligenceService) ListFeeds(ctx context.Context, f FeedFilter) (FeedPage, error) {
	if _, err := s.authorize(ctx, op{action: "feed.list", objectType: "feed", need: ScopeRead}); err != nil {
		return FeedPage{}, err
	}
	stored, err := s.deps.Feeds.ListFeeds(ctx)
	if err != nil {
		return FeedPage{}, Internal(err.Error())
	}
	limit := s.limit(f.Limit)
	page := FeedPage{Feeds: []Feed{}}
	started := f.Cursor == ""
	for _, sf := range stored {
		if !started {
			if strconv.FormatInt(sf.ID, 10) == f.Cursor {
				started = true
			}
			continue
		}
		if f.Enabled != nil && sf.Enabled != *f.Enabled {
			continue
		}
		if f.Category != "" && sf.Class != f.Category {
			continue
		}
		page.Feeds = append(page.Feeds, s.renderFeed(ctx, sf))
		if len(page.Feeds) == limit {
			page.Next = strconv.FormatInt(sf.ID, 10)
			break
		}
	}
	return page, nil
}

func (s *intelligenceService) GetFeed(ctx context.Context, id string) (Feed, error) {
	if _, err := s.authorize(ctx, op{action: "feed.get", objectType: "feed", objectID: id, need: ScopeRead}); err != nil {
		return Feed{}, err
	}
	sf, err := s.findFeed(ctx, id)
	if err != nil {
		return Feed{}, err
	}
	return s.renderFeed(ctx, sf), nil
}

func (s *intelligenceService) CreateFeed(ctx context.Context, spec FeedSpec) (Feed, error) {
	p, err := s.authorize(ctx, op{action: "feed.create", objectType: "feed", objectID: spec.Name, need: ScopeAdmin})
	if err != nil {
		return Feed{}, err
	}
	if strings.TrimSpace(spec.Name) == "" {
		return Feed{}, Invalid("name", "name is required")
	}
	if strings.TrimSpace(spec.URL) == "" {
		return Feed{}, Invalid("url", "url is required")
	}
	if spec.RefreshEvery <= 0 {
		return Feed{}, Invalid("refresh_every", "must be positive")
	}
	// A feed cannot be paused in this build, so a spec asking for one is refused rather than
	// registered as enabled: a caller (or an agent) that asked for a paused feed and received
	// a syncing one holds a belief the product does not honour.
	if spec.Enabled != nil && !*spec.Enabled {
		return Feed{}, Invalid("enabled",
			"this build cannot pause a feed: a registered feed always syncs on its refresh interval. "+
				"Delete the feed to stop it syncing.")
	}
	// The dialect names the parser the fetched bytes are read with. A value no parser accepts
	// would be stored and then fail on the first sync, after the caller could have fixed it, so
	// it is refused here with the field and the shapes this build parses. An omitted dialect is
	// hosts, the shape a source starts as.
	if spec.Dialect == "" {
		spec.Dialect = intelligence.DialectHosts
	} else if !intelligence.Parseable(spec.Dialect) {
		return Feed{}, Invalid("dialect", fmt.Sprintf(
			"dialect %q is not one this build parses; accepted values: %s. "+
				"Omit the field to use %s.",
			spec.Dialect, strings.Join(intelligence.Dialects, ", "), intelligence.DialectHosts))
	}
	sf, err := s.deps.Feeds.CreateFeed(ctx, storage.NewFeed{
		Name:         spec.Name,
		Format:       storage.Format(spec.Dialect),
		URL:          spec.URL,
		License:      spec.License,
		TermsURL:     spec.TermsURL,
		AckBy:        spec.AckBy,
		Class:        spec.Category,
		RefreshEvery: spec.RefreshEvery,
	})
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "feed.create", objectType: "feed", objectID: spec.Name, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return Feed{}, fromStoreError(err, "feed", spec.Name)
	}
	if err := s.auditResult(ctx, p, op{action: "feed.create", objectType: "feed", objectID: strconv.FormatInt(sf.ID, 10), need: ScopeAdmin},
		audit.OutcomeAllowed, ""); err != nil {
		return Feed{}, err
	}
	return s.renderFeed(ctx, sf), nil
}

func (s *intelligenceService) DeleteFeed(ctx context.Context, id string) error {
	p, err := s.authorize(ctx, op{action: "feed.delete", objectType: "feed", objectID: id, need: ScopeAdmin})
	if err != nil {
		return err
	}
	sf, err := s.findFeed(ctx, id)
	if err != nil {
		return err
	}
	entries := 0
	if last, err := s.deps.Feeds.LastSuccessfulSync(ctx, sf.ID); err == nil {
		entries = last.EntryCount
	}
	if err := s.deps.Feeds.DeleteFeed(ctx, sf.ID); err != nil {
		if errors.Is(err, storage.ErrNoFeed) {
			return NotFound("feed", id)
		}
		_ = s.auditResult(ctx, p, op{action: "feed.delete", objectType: "feed", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return Internal(err.Error())
	}
	return s.auditResult(ctx, p, op{action: "feed.delete", objectType: "feed", objectID: id, need: ScopeAdmin},
		audit.OutcomeAllowed, fmt.Sprintf("previous entry count %d", entries))
}

func (s *intelligenceService) SyncFeed(ctx context.Context, id string) (SyncReport, error) {
	p, err := s.authorize(ctx, op{action: "feed.sync", objectType: "feed", objectID: id, need: ScopeAdmin})
	if err != nil {
		return SyncReport{}, err
	}
	sf, err := s.findFeed(ctx, id)
	if err != nil {
		return SyncReport{}, err
	}
	if !sf.Enabled {
		_ = s.auditResult(ctx, p, op{action: "feed.sync", objectType: "feed", objectID: id, need: ScopeAdmin},
			audit.OutcomeDenied, "feed is disabled")
		return SyncReport{}, Conflict("feed " + id + " is disabled")
	}
	res, err := s.deps.Syncer.Sync(ctx, sf)
	report := SyncReport{
		FeedID:         id,
		FeedName:       sf.Name,
		Outcome:        string(res.Outcome),
		SyncID:         res.SyncID,
		EntriesWritten: res.EntriesWritten,
		EntriesDeleted: res.EntriesDeleted,
		EntryCount:     res.EntryCount,
		DropCount:      res.DropCount,
		Detail:         res.Detail,
	}
	if err != nil {
		_ = s.auditResult(ctx, p, op{action: "feed.sync", objectType: "feed", objectID: id, need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return report, Internal(err.Error())
	}
	outcome := audit.OutcomeAllowed
	if res.Outcome != ingest.OutcomeOK && res.Outcome != ingest.OutcomeUnchanged {
		outcome = audit.OutcomeFailed
	}
	if err := s.auditResult(ctx, p, op{action: "feed.sync", objectType: "feed", objectID: id, need: ScopeAdmin},
		outcome, report.Detail); err != nil {
		return report, err
	}
	if outcome == audit.OutcomeFailed {
		// A sync that did not apply is a failed operation, not a successful call with a sad
		// field: an agent branching on the exit code must not read fetch_failed as success.
		return report, Upstream("sync " + report.Outcome + ": " + report.Detail)
	}
	return report, nil
}

func (s *intelligenceService) SyncAll(ctx context.Context) (SyncAllReport, error) {
	p, err := s.authorize(ctx, op{action: "feed.sync_all", objectType: "feed", need: ScopeAdmin})
	if err != nil {
		return SyncAllReport{}, err
	}
	feeds, err := s.deps.Feeds.ListFeeds(ctx)
	if err != nil {
		return SyncAllReport{}, Internal(err.Error())
	}
	out := SyncAllReport{Reports: []SyncReport{}}
	for _, sf := range feeds {
		if !sf.Enabled {
			continue
		}
		res, err := s.deps.Syncer.Sync(ctx, sf)
		r := SyncReport{
			FeedID: strconv.FormatInt(sf.ID, 10), FeedName: sf.Name, Outcome: string(res.Outcome),
			SyncID: res.SyncID, EntriesWritten: res.EntriesWritten, EntriesDeleted: res.EntriesDeleted,
			EntryCount: res.EntryCount, DropCount: res.DropCount, Detail: res.Detail,
		}
		if err != nil {
			// The syncer could not carry the call out — the store could not record or apply
			// it — so there is no per-feed verdict to report. That is the one condition the
			// outcome value "error" names, and it is the only place it is produced.
			r.Outcome = string(ingest.OutcomeError)
			r.Detail = err.Error()
			out.Failed++
		} else if res.Outcome == ingest.OutcomeOK || res.Outcome == ingest.OutcomeUnchanged {
			out.OK++
		} else {
			out.Failed++
		}
		out.Reports = append(out.Reports, r)
	}
	outcome := audit.OutcomeAllowed
	if out.Failed > 0 {
		outcome = audit.OutcomeFailed
	}
	if err := s.auditResult(ctx, p, op{action: "feed.sync_all", objectType: "feed", need: ScopeAdmin},
		outcome, fmt.Sprintf("%d ok, %d failed", out.OK, out.Failed)); err != nil {
		return out, err
	}
	return out, nil
}

func (s *intelligenceService) Publish(ctx context.Context) (PublishResult, error) {
	p, err := s.authorize(ctx, op{action: "generation.publish", objectType: "generation", need: ScopeAdmin})
	if err != nil {
		return PublishResult{}, err
	}
	res, err := s.deps.Publisher.Compile(ctx)
	if err != nil {
		if errors.Is(err, ingest.ErrPublishBusy) {
			_ = s.auditResult(ctx, p, op{action: "generation.publish", objectType: "generation", need: ScopeAdmin},
				audit.OutcomeFailed, "busy")
			return PublishResult{}, Busy("another publication is in progress; retry shortly")
		}
		// The generation did not load: say so per policy rather than leaving every policy
		// at accepted while an agent waits for an engine state that will not arrive.
		s.markEnforcement(ctx, policy.EnforcementFailed.String(), 0, err.Error())
		_ = s.auditResult(ctx, p, op{action: "generation.publish", objectType: "generation", need: ScopeAdmin},
			audit.OutcomeFailed, err.Error())
		return PublishResult{}, Internal(err.Error())
	}
	out := PublishResult{
		Generation:  res.Generation,
		Rules:       res.Rules,
		ContentHash: res.ContentHash,
		Unchanged:   res.Unchanged,
		Refused:     res.Refused,
		Repaired:    res.Repaired,
	}
	outcome := audit.OutcomeAllowed
	if res.Refused != "" {
		outcome = audit.OutcomeFailed
		s.markEnforcement(ctx, policy.EnforcementFailed.String(), res.Generation, res.Refused)
	} else {
		s.markEnforcement(ctx, policy.EnforcementLoadedByEngine.String(), res.Generation, "")
	}
	if err := s.auditResult(ctx, p, op{action: "generation.publish", objectType: "generation", objectID: strconv.FormatUint(res.Generation, 10), need: ScopeAdmin},
		outcome, res.Refused); err != nil {
		return out, err
	}
	// One event per generation that landed, not per policy: the generation is the unit an
	// enforcement change moves in, and a refused or unchanged compile moved nothing.
	if res.Refused == "" && !res.Unchanged {
		_ = s.publishEvent(events.TypePolicyPublished, PolicyPublishedEvent{
			Generation: res.Generation, Rules: res.Rules, ContentHash: string(res.ContentHash), Cause: "publish",
		})
	}
	return out, nil
}

func (s *intelligenceService) PublishStatus(ctx context.Context) (PublishStatus, error) {
	if _, err := s.authorize(ctx, op{action: "generation.status", objectType: "generation", need: ScopeRead}); err != nil {
		return PublishStatus{}, err
	}
	gen, err := s.deps.Publisher.LatestGeneration(ctx)
	if err != nil {
		return PublishStatus{}, Internal(err.Error())
	}
	out := PublishStatus{
		Generation:  gen.Generation,
		Rules:       gen.Rules,
		ContentHash: gen.ContentHash,
		WrittenAt:   gen.WrittenAt,
		Compiler:    gen.Compiler,
	}
	if s.deps.Engine != nil {
		out.Engine = s.deps.Engine.Status()
	}
	feeds, err := s.deps.Feeds.ListFeeds(ctx)
	if err == nil {
		for _, sf := range feeds {
			if sf.Enabled && s.freshness(ctx, sf).Stale {
				out.StaleFeeds = append(out.StaleFeeds, strconv.FormatInt(sf.ID, 10))
			}
		}
	}
	out.Enforcement, out.EnforcementStates = s.enforcementView(ctx)
	out.Retention = s.retentionStatus(ctx)
	out.Detection = s.detectionStatus()
	out.Evidence = s.evidenceStatus()
	return out, nil
}

// markEnforcement stamps every active policy with a generation-level outcome. It is a
// best-effort derivation: a storage failure here must not turn a successful publish into a
// failed call, but the next status read will show the state that was actually written.
//
// Monitor policies are stamped by nobody: their rules never reach the engine, so a
// generation-level outcome says nothing about them — stamping one would claim the engine
// holds rules it does not, or failed to hold them, when the mode guarantees it holds none.
// The state authoring wrote is the whole truth for a monitor row; enforcementView and
// TestPolicy render it accordingly.
func (s *intelligenceService) markEnforcement(ctx context.Context, state string, generation uint64, detail string) {
	rows, err := s.deps.Policies.ActivePolicies(ctx)
	if err != nil {
		return
	}
	for _, row := range rows {
		if row.Mode == policy.ModeMonitor.String() {
			continue
		}
		_ = s.deps.Policies.SetEnforcement(ctx, row.ID, state, generation, s.now(), detail)
	}
}

// enforcementView renders the per-policy state machine and its counts. It reads every
// policy, including revoked ones, so a state that has vanished is visible rather than
// silently absent. Monitor rows are rendered through monitorEnforcement — the states the
// mode makes possible — so a stamp written before monitor policies were excluded from the
// rule table cannot read here as the engine holding (or failing to hold) their rules.
func (s *intelligenceService) enforcementView(ctx context.Context) ([]PolicyEnforcement, map[string]int) {
	rows, err := s.deps.Policies.ListPolicies(ctx, "", "", 1000)
	if err != nil {
		return []PolicyEnforcement{}, map[string]int{}
	}
	out := make([]PolicyEnforcement, 0, len(rows))
	counts := map[string]int{}
	for _, row := range rows {
		state := row.Enforcement
		if state == "" {
			state = policy.EnforcementUnknown.String()
		}
		detail := row.EnfDetail
		if row.Mode == policy.ModeMonitor.String() {
			var stored policy.EnforcementState
			if err := stored.UnmarshalText([]byte(state)); err != nil {
				// A stored state that is not a wire value cannot be rendered as one;
				// unknown is the honest rendering for a row no valid state wrote.
				stored = policy.EnforcementUnknown
			}
			mapped := monitorEnforcement(policy.EnforcementStatus{
				State: stored, Generation: row.EnfGeneration, Detail: detail,
			})
			state = mapped.State.String()
			detail = mapped.Detail
		}
		counts[state]++
		out = append(out, PolicyEnforcement{
			PolicyID: row.ID, Name: row.Name, State: state,
			Generation: row.EnfGeneration, Detail: detail,
		})
	}
	return out, counts
}

// FeedFreshness is the staleness verdict for one feed.
type FeedFreshness struct {
	FeedID      string        `json:"feed_id"`
	LastSyncAt  time.Time     `json:"last_sync_at,omitempty"`
	Age         time.Duration `json:"age"`
	Stale       bool          `json:"stale"`
	Severity    string        `json:"severity"`
	SourceStale bool          `json:"source_stale"`
}

// freshness derives one feed's state from its last successful sync and its own interval.
func (s *intelligenceService) freshness(ctx context.Context, sf storage.Feed) FeedFreshness {
	out := FeedFreshness{FeedID: strconv.FormatInt(sf.ID, 10), Severity: "ok"}
	last, err := s.deps.Feeds.LastSuccessfulSync(ctx, sf.ID)
	if err != nil {
		out.Stale = false // never_synced is its own state, not stale (D57)
		out.Severity = "never_synced"
		return out
	}
	state := ingest.State(true, last.FinishedAt, sf.RefreshEvery, sf.Class, s.now())
	out.LastSyncAt = last.FinishedAt
	out.Age = s.now().Sub(last.FinishedAt)
	switch state {
	case ingest.Critical:
		out.Stale, out.Severity = true, "critical"
	case ingest.Warning:
		out.Stale, out.Severity = true, "warning"
	}
	return out
}

func (s *intelligenceService) renderFeed(ctx context.Context, sf storage.Feed) Feed {
	enabled := sf.Enabled
	out := Feed{
		ID: strconv.FormatInt(sf.ID, 10), Name: sf.Name, URL: sf.URL,
		Dialect: string(sf.Format), Category: sf.Class, Enabled: enabled,
		RefreshEvery: sf.RefreshEvery, License: sf.License, TermsURL: sf.TermsURL,
		AckBy: sf.AckBy, CreatedAt: sf.CreatedAt, UpdatedAt: sf.UpdatedAt,
	}
	out.AckAt = sf.AckAt
	f := s.freshness(ctx, sf)
	out.Freshness = f.Severity
	if !f.LastSyncAt.IsZero() {
		t := f.LastSyncAt
		out.LastSync = &t
	}
	if last, err := s.deps.Feeds.LastSuccessfulSync(ctx, sf.ID); err == nil {
		out.Entries = last.EntryCount
	}
	return out
}

func (s *intelligenceService) findFeed(ctx context.Context, id string) (storage.Feed, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return storage.Feed{}, NotFound("feed", id)
	}
	sf, err := s.deps.Feeds.GetFeed(ctx, n)
	if errors.Is(err, storage.ErrNoFeed) {
		return storage.Feed{}, NotFound("feed", id)
	}
	if err != nil {
		return storage.Feed{}, Internal(err.Error())
	}
	return sf, nil
}

// fromStoreError maps storage's validation refusals to a typed service error without
// inventing a status inside storage.
func fromStoreError(err error, what, id string) error {
	var lic *storage.LicenseError
	if errors.As(err, &lic) {
		// The gate's own text names the internal rule that implements it; the caller needs the
		// field, the source and what the rule is, not the name of the document.
		return Invalid(lic.Missing(), fmt.Sprintf("feed %q from %s: %s is required before any bytes "+
			"are fetched; a third-party feed may not be imported without a recorded licence, terms "+
			"URL and acknowledging operator", lic.FeedName, lic.URL, lic.Missing()))
	}
	var taken *storage.FeedNameTakenError
	if errors.As(err, &taken) {
		return Conflict("feed name " + strconv.Quote(taken.Name) + " is already registered")
	}
	if errors.Is(err, storage.ErrNoFeed) {
		return NotFound(what, id)
	}
	// A name already in use is the caller's mistake, and the collision is known exactly: say
	// which name, and what would make the call succeed, instead of repeating the storage
	// engine's constraint text.
	if errors.Is(err, storage.ErrFeedNameTaken) {
		return &Error{
			Code:   CodeConflict,
			Detail: "a feed named " + strconv.Quote(id) + " is already registered",
			Hint:   "delete the feed with that name, or create this one under a different name",
		}
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "storage: ") && (strings.Contains(msg, "is required") ||
		strings.Contains(msg, "must be positive") || strings.Contains(msg, "is required before")) {
		return Invalid("", msg)
	}
	return Internal(msg)
}

var _ = sort.Strings
