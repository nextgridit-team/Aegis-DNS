package app

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// How long a mark lasts: the default, and the most one request may ask for. A mark hides
// behaviour, so somebody has to look again from time to time.
const (
	DefaultMarkTTL = 30 * 24 * time.Hour
	MaxMarkTTL     = 90 * 24 * time.Hour

	minMarkTTL  = time.Minute
	maxMarkNote = 500
)

// FindingMarkStore is the repository of marks: findings an operator expects. The detection pass
// reads and counts on it through the store itself.
type FindingMarkStore interface {
	MarkFindingExpected(ctx context.Context, m storage.FindingMark) (storage.FindingMark, bool, error)
	ListFindingMarks(ctx context.Context, at time.Time, cursor string, limit int) ([]storage.FindingMark, error)
	RemoveFindingMark(ctx context.Context, id string) error
	ExpiredFindingMarks(ctx context.Context, at time.Time) ([]storage.FindingMark, error)
	DropExpiredFindingMark(ctx context.Context, id string, at time.Time) error
}

// FindingExpectation is the request to mark one finding as expected. The note is required: a
// mark hides behaviour, and whoever reads the list later has to know why. A zero TTL is the
// default.
type FindingExpectation struct {
	Note string        `json:"note"`
	TTL  time.Duration `json:"ttl,omitempty"`
}

// FindingMarkFilter pages the marks.
type FindingMarkFilter struct {
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// FindingMarkPage is one page of marks.
type FindingMarkPage struct {
	Marks []storage.FindingMark `json:"marks"`
	Next  string                `json:"next,omitempty"`
}

func (e *FindingExpectation) validate() error {
	e.Note = strings.TrimSpace(e.Note)
	switch {
	case e.Note == "":
		return Invalid("note", "marking a finding as expected must say why")
	case len(e.Note) > maxMarkNote:
		return Invalidf("note", "must be at most %d bytes", maxMarkNote)
	}
	if e.TTL == 0 {
		e.TTL = DefaultMarkTTL
	}
	if e.TTL < minMarkTTL || e.TTL > MaxMarkTTL {
		return Invalidf("ttl", "must be between %s and %s", minMarkTTL, MaxMarkTTL)
	}
	return nil
}

func (s *findingService) MarkFindingExpected(ctx context.Context, id string, e FindingExpectation) (storage.FindingMark, error) {
	o := op{action: "finding.mark_expected", objectType: "finding", objectID: id, need: ScopeAdmin}
	p, err := s.authorize(ctx, o)
	if err != nil {
		return storage.FindingMark{}, err
	}
	if err := e.validate(); err != nil {
		return storage.FindingMark{}, err
	}
	fstore, err := s.findingsStore()
	if err != nil {
		return storage.FindingMark{}, err
	}
	now := s.now()
	m, closed, err := fstore.MarkFindingExpected(ctx, storage.FindingMark{
		ID: s.id("exp"), FindingID: id, Note: e.Note, MarkedAt: now, ExpiresAt: now.Add(e.TTL),
	})
	if err != nil {
		return storage.FindingMark{}, findingMarkProblem(id, err)
	}
	if err := s.auditResult(ctx, p, o, audit.OutcomeAllowed,
		"mark "+m.ID+" until "+m.ExpiresAt.Format(time.RFC3339)+" up to severity "+m.Severity+": "+e.Note); err != nil {
		return storage.FindingMark{}, err
	}
	if closed {
		s.announceClose(id)
	}
	return m, nil
}

// findingMarkProblem maps the store's refusal to the problem the caller reads.
func findingMarkProblem(id string, err error) *Error {
	switch {
	case errors.Is(err, storage.ErrNoFinding):
		return NotFound("finding", id)
	case errors.Is(err, storage.ErrNewerFinding):
		return Conflict("finding " + id + " is closed and a newer one with the same detector, client and domain is live; mark that one")
	case errors.Is(err, storage.ErrFindingWithoutClient):
		return Conflict("finding " + id + " names no client; a mark on it would cover every client without a binding")
	case errors.Is(err, storage.ErrTooManyFindingMarks):
		return Conflict("the most marks this server keeps are in use; remove one first")
	default:
		return Internal(err.Error())
	}
}

func (s *findingService) ListExpectedFindings(ctx context.Context, f FindingMarkFilter) (FindingMarkPage, error) {
	if _, err := s.authorize(ctx, op{action: "finding.list_expected", objectType: "finding_mark", need: ScopeRead}); err != nil {
		return FindingMarkPage{}, err
	}
	fstore, err := s.findingsStore()
	if err != nil {
		return FindingMarkPage{}, err
	}
	limit := s.limit(f.Limit)
	rows, err := fstore.ListFindingMarks(ctx, s.now(), f.Cursor, limit+1)
	if err != nil {
		return FindingMarkPage{}, Internal(err.Error())
	}
	page := FindingMarkPage{Marks: []storage.FindingMark{}}
	if len(rows) > limit {
		// One row past the page: it is only here to say the page continues.
		rows = rows[:limit]
		page.Next = storage.FindingMarkCursor(rows[limit-1])
	}
	page.Marks = append(page.Marks, rows...)
	return page, nil
}

func (s *findingService) RemoveExpectedFinding(ctx context.Context, id string) error {
	o := op{action: "finding.remove_expected", objectType: "finding_mark", objectID: id, need: ScopeRespond}
	p, err := s.authorize(ctx, o)
	if err != nil {
		return err
	}
	fstore, err := s.findingsStore()
	if err != nil {
		return err
	}
	if err := fstore.RemoveFindingMark(ctx, id); errors.Is(err, storage.ErrNoFindingMark) {
		return NotFound("finding mark", id)
	} else if err != nil {
		return Internal(err.Error())
	}
	return s.auditResult(ctx, p, o, audit.OutcomeAllowed, "")
}

// MarkExpirer removes marks that ran out and records each in the audit log, as a system action.
// An expired mark covers nothing from its expiry time on, whether or not this has run.
type MarkExpirer struct {
	base
	log *slog.Logger
}

// NewMarkExpirer builds the job from the same dependencies as the services.
func NewMarkExpirer(deps Deps, log *slog.Logger) *MarkExpirer {
	if deps.Now == nil {
		deps.Now = func() time.Time { return time.Now().UTC() }
	}
	if deps.NewID == nil {
		deps.NewID = randomID
	}
	return &MarkExpirer{base: base{deps: deps}, log: log}
}

// Tick handles one page of expired marks. The audit entry comes first, so a crash in between can
// repeat an entry and never lose one.
func (e *MarkExpirer) Tick(ctx context.Context) error {
	now := e.now()
	marks, err := e.deps.Findings.ExpiredFindingMarks(ctx, now)
	if err != nil {
		return err
	}
	for _, m := range marks {
		o := op{action: "finding.expected_expired", objectType: "finding_mark", objectID: m.ID}
		if err := e.auditResult(ctx, Principal{}, o, audit.OutcomeAllowed, "expired at "+m.ExpiresAt.Format(time.RFC3339)); err != nil {
			return err
		}
		if err := e.deps.Findings.DropExpiredFindingMark(ctx, m.ID, now); err != nil {
			return err
		}
	}
	return nil
}

// Run ticks until ctx is cancelled. A failed tick is logged and the next one tries again.
func (e *MarkExpirer) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := e.Tick(ctx); err != nil && e.log != nil {
				e.log.Warn("expired finding marks were not removed", "error", err)
			}
		}
	}
}

// announceClose publishes that an operator ended a finding. The audit entry is the record: a
// delivery problem does not undo the close, and the listing shows it either way.
func (s *findingService) announceClose(id string) {
	if err := s.publishEvent(events.TypeFindingClosed, FindingClosedEvent{
		ID: id, Reason: storage.CloseReasonOperator, Closed: s.now(),
	}); err != nil {
		_ = err
	}
}
