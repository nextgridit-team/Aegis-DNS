// Package retention prunes recorded queries, the audit log, closed findings and external
// evidence on a clock, one bounded batch per tick, and reports what it did.
//
// The rules this package holds, and why:
//
//   - A window is the only thing that decides what is due. A zero audit window means the
//     audit log is never pruned: the log is the record of who changed what, and a default
//     that removes part of it is a decision an operator did not make. The window's absence is
//     announced once at start-up rather than every tick. The findings window has no such
//     zero: a finding names a client, and a store that names clients does not default to
//     keeping them for ever.
//   - One batch per table per tick. A table with more work than one batch is drained over
//     several ticks, so a prune never holds the store's write lock for a whole pass; the
//     result says `more` so the next tick knows it has more to do.
//   - A prune is reported, not silent. A pass that removed rows publishes an event; a pass
//     that failed publishes one and leaves a durable record; a pass that found nothing due
//     publishes nothing, so the event means the log moved, not that the clock ticked.
//
// The package owns the schedule and the reporting only. The deletion, the anchor and the
// record of the pass are one storage transaction (internal/storage/retention.go), and the
// chain arithmetic is internal/audit's.
package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Store is the seam the sweeper needs: prune one bounded batch of one table, and record a
// failure. It has no method that can delete an arbitrary row set, which is how "a prune is a
// bounded prefix" is enforced by the type rather than by a comment.
type Store interface {
	PruneQueries(ctx context.Context, cutoff time.Time, batch int) (storage.PruneResult, error)
	PruneAudit(ctx context.Context, cutoff time.Time, batch int) (storage.PruneResult, error)
	PruneFindings(ctx context.Context, cutoff time.Time, batch int) (storage.PruneResult, error)
	PruneEvidence(ctx context.Context, cutoff time.Time, batch int) (storage.PruneResult, error)
	RecordPruneFailure(ctx context.Context, target string, cutoff time.Time, detail string)
}

// Publisher is the bus seam. *events.Bus satisfies it.
type Publisher interface {
	Publish(typ string, payload any) (events.Event, error)
}

// Policy is the retention policy: how long each table is kept, how often a pass runs and how
// much one pass may remove. It is the settings a deployment gives aegisd, and every field is
// validated before the first deletion.
//
// A window is measured back from now: a row stamped older than the window is due. QueryWindow
// is required and positive, because the query log is telemetry that would otherwise grow
// without bound. AuditWindow may be zero, and zero means the audit log is never pruned: the
// audit log is the record of who changed what, and removing part of it is a decision an
// operator makes by setting a window. When set it must be at least as long as the query
// window, because the audit log records the queries whose retention it outlives.
//
// FindingWindow is how long a closed finding is kept after it closed, and it has no zero:
// unlike the audit log, a finding names a client, so a store that names clients does not
// keep them for ever by default, and an operator who wants longer history sets a longer
// window. Open and acknowledged findings are never due whatever the window says, because the
// store refuses to prune a finding an operator may still be reading; the window starts
// counting when the finding closes. A finding window longer than the query window is legal
// and useful - findings are meant to outlive the raw queries they summarise, the same way
// the audit log does - so the two are validated independently.
type Policy struct {
	QueryWindow time.Duration
	// AuditWindow is how long an audit entry is kept. Zero keeps them for ever.
	AuditWindow time.Duration
	// FindingWindow is how long a closed finding is kept after closed_at.
	FindingWindow time.Duration
	// EvidenceWindow is how long an external evidence record is kept after it was stored,
	// and it follows the finding window's rule for the finding window's reason: evidence
	// names a client, so it is not kept for ever by default. The window is measured from
	// stored_at, this product's clock, never the source's: a source with a broken clock
	// cannot extend how long its records are held. Evidence is context for findings, so
	// it may outlive the raw queries the same way findings do, and it is validated on
	// its own.
	EvidenceWindow time.Duration
	// SweepInterval is how often a pass runs, so it is also the rate a backlog drains at.
	SweepInterval time.Duration
	// BatchSize is the most rows one table loses per pass: it bounds one transaction, not one
	// prune.
	BatchSize int
}

// DefaultPolicy is what a deployment that configures nothing gets.
func DefaultPolicy() Policy {
	return Policy{
		// A month of recorded queries covers the previews, the stats window and a
		// post-incident look back; the table is telemetry, not a record.
		QueryWindow: 30 * 24 * time.Hour,
		// Zero is deliberate. See AuditWindow.
		AuditWindow: 0,
		// A month of closed findings matches the query window the findings summarise, and
		// the design names it: 720h.
		FindingWindow: 720 * time.Hour,
		// A month of external evidence matches the finding window it is context for:
		// evidence that outlives the finding it explains has nobody left to explain it to.
		EvidenceWindow: 720 * time.Hour,
		SweepInterval:  DefaultInterval,
		BatchSize:      DefaultBatch,
	}
}

// DefaultBatch is the rows one pass removes when nothing configures it.
const DefaultBatch = 1000

// DefaultInterval is how often the sweeper ticks when nothing configures it.
const DefaultInterval = 5 * time.Minute

// Validate refuses a policy that cannot be applied, and names the setting it refused so the
// operator can find the flag. It is a start-up error, never a warning: a policy that is not
// applied leaves a table growing, and a window that is applied when it should not be deletes
// rows nobody agreed to lose.
func (p Policy) Validate() error {
	if p.QueryWindow <= 0 {
		return fmt.Errorf("retention: the query window %s must be a positive duration "+
			"(-retention-query-window): recorded queries are pruned after this window", p.QueryWindow)
	}
	if p.AuditWindow < 0 {
		return fmt.Errorf("retention: the audit window %s must be a positive duration or 0 to "+
			"never prune (-retention-audit-window)", p.AuditWindow)
	}
	if p.AuditWindow > 0 && p.AuditWindow < p.QueryWindow {
		return fmt.Errorf("retention: the audit window %s must be at least the query window %s "+
			"(-retention-audit-window): the audit log records the queries whose retention it outlives",
			p.AuditWindow, p.QueryWindow)
	}
	if p.FindingWindow <= 0 {
		return fmt.Errorf("retention: the finding window %s must be a positive duration "+
			"(-detection-finding-window): closed findings are pruned after this window, counted "+
			"from when the finding closed, because a store that names clients does not keep them for ever",
			p.FindingWindow)
	}
	if p.EvidenceWindow <= 0 {
		return fmt.Errorf("retention: the evidence window %s must be a positive duration "+
			"(-evidence-retention-window): external evidence is pruned after this window, counted "+
			"from when this product stored it, because a store that names clients does not keep them for ever",
			p.EvidenceWindow)
	}
	if p.SweepInterval <= 0 {
		return fmt.Errorf("retention: the sweep interval %s must be a positive duration "+
			"(-retention-interval)", p.SweepInterval)
	}
	if p.BatchSize < 1 {
		return fmt.Errorf("retention: the batch size %d must be at least 1 (-retention-batch): "+
			"it is the most rows one pass removes from one table", p.BatchSize)
	}
	return nil
}

// Payload is one retention.pruned body: the table, the boundary that was applied, what it
// cost and where the audit chain now begins.
type Payload struct {
	Target         string     `json:"target"`
	Cutoff         time.Time  `json:"cutoff"`
	RowsDeleted    int        `json:"rows_deleted"`
	OldestRetained *time.Time `json:"oldest_retained_at,omitempty"`
	More           bool       `json:"more"`
	DurationMS     int64      `json:"duration_ms"`
	AnchorSeq      int64      `json:"anchor_seq,omitempty"`
	AnchorHash     string     `json:"anchor_hash,omitempty"`
}

// DisabledPayload is one retention.disabled body: a table no window applies to.
type DisabledPayload struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// Report is what one tick did: one result per table that ran, and every error it met. A tick
// with one failed table still runs the other, because the two windows are independent.
type Report struct {
	Runs   []storage.PruneResult
	Errors []error
}

// Sweeper prunes on a clock.
type Sweeper struct {
	Store  Store
	Bus    Publisher
	Policy Policy
	Now    func() time.Time
	Log    *slog.Logger
}

// Tick runs at most one bounded pass per table and returns what each did. A failure on one
// table does not skip the other: an audit log that cannot be pruned must not stop the query
// log being pruned, and the report carries both outcomes.
func (s *Sweeper) Tick(ctx context.Context) (Report, error) {
	if s.Store == nil {
		return Report{}, nil
	}
	if err := s.Policy.Validate(); err != nil {
		return Report{}, err
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	at := now().UTC()
	var rep Report
	rep.add(s.prune(ctx, storage.TargetQueryLog, at.Add(-s.Policy.QueryWindow), s.Policy.BatchSize))
	if s.Policy.AuditWindow > 0 {
		rep.add(s.prune(ctx, storage.TargetAuditLog, at.Add(-s.Policy.AuditWindow), s.Policy.BatchSize))
	}
	// Findings always run: the window has no zero sentinel, so the pass is unconditional
	// and the store decides what is due - which is closed findings only.
	rep.add(s.prune(ctx, storage.TargetFindings, at.Add(-s.Policy.FindingWindow), s.Policy.BatchSize))
	// Evidence always runs, for the same reason: the window has no zero sentinel. The
	// boundary is stored_at, this product's clock, so the pass is due by what this
	// product did, not by what the source's clock claims.
	rep.add(s.prune(ctx, storage.TargetEvidence, at.Add(-s.Policy.EvidenceWindow), s.Policy.BatchSize))
	return rep, errors.Join(rep.Errors...)
}

type run struct {
	res storage.PruneResult
	err error
}

// add folds one table's result into the report.
func (r *Report) add(x run) {
	if x.err != nil {
		r.Errors = append(r.Errors, x.err)
		return
	}
	r.Runs = append(r.Runs, x.res)
}

// prune runs one bounded pass and publishes what it did.
func (s *Sweeper) prune(ctx context.Context, target string, cutoff time.Time, batch int) run {
	var (
		res storage.PruneResult
		err error
	)
	switch target {
	case storage.TargetQueryLog:
		res, err = s.Store.PruneQueries(ctx, cutoff, batch)
	case storage.TargetAuditLog:
		res, err = s.Store.PruneAudit(ctx, cutoff, batch)
	case storage.TargetFindings:
		res, err = s.Store.PruneFindings(ctx, cutoff, batch)
	case storage.TargetEvidence:
		res, err = s.Store.PruneEvidence(ctx, cutoff, batch)
	default:
		return run{err: fmt.Errorf("retention: unknown prune target %q", target)}
	}
	if err != nil {
		// Durable before the event: a store that refuses this write is the store that could
		// not prune, and the bus is the shorter-lived of the two records.
		s.Store.RecordPruneFailure(ctx, target, cutoff, err.Error())
		s.publish(events.TypeRetentionPruneFailed, map[string]any{
			"target": target, "cutoff": cutoff.UTC(), "error": err.Error(),
		})
		if s.Log != nil {
			s.Log.Warn("retention prune failed", "target", target, "cutoff", cutoff.UTC(), "error", err)
		}
		return run{err: fmt.Errorf("retention: prune %s: %w", target, err)}
	}
	if res.Deletions > 0 {
		s.publish(events.TypeRetentionPruned, Payload{
			Target:         res.Target,
			Cutoff:         res.Cutoff.UTC(),
			RowsDeleted:    res.Deletions,
			OldestRetained: res.OldestRetained,
			More:           res.More,
			DurationMS:     res.Duration.Milliseconds(),
			AnchorSeq:      res.AnchorSeq,
			AnchorHash:     res.AnchorHash.String(),
		})
	}
	if s.Log != nil && res.Deletions > 0 {
		s.Log.Info("retention pruned", "target", res.Target, "rows", res.Deletions,
			"cutoff", res.Cutoff.UTC(), "more", res.More)
	}
	return run{res: res}
}

// Announce publishes one retention.disabled event per table that has no window, so a
// deployment where the audit log is kept for ever says so instead of looking like a prune that
// keeps finding nothing. It is called once at start-up, not per tick: the fact does not
// change, and a per-tick event would displace the events that do.
func (s *Sweeper) Announce(ctx context.Context) {
	if s.Policy.AuditWindow > 0 {
		return
	}
	s.publish(events.TypeRetentionDisabled, DisabledPayload{
		Target: storage.TargetAuditLog,
		Reason: "no audit window is configured: the audit log is retained and never pruned",
	})
}

// publish puts one event on the bus. A bus that is absent or refusing is not a reason to fail
// a prune that already committed: the durable record is the pass, the event is the notice.
func (s *Sweeper) publish(typ string, payload any) {
	if s.Bus == nil {
		return
	}
	if _, err := s.Bus.Publish(typ, payload); err != nil && s.Log != nil {
		s.Log.Warn("retention event not published", "type", typ, "error", err)
	}
}

// Run ticks until ctx is cancelled. It announces the disabled windows once, then prunes on the
// interval; a failed tick is logged and the next one retries, because a window that stops
// being applied is a table that grows without bound.
func (s *Sweeper) Run(ctx context.Context) {
	s.Announce(ctx)
	every := s.Policy.SweepInterval
	if every <= 0 {
		every = DefaultInterval
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Tick(ctx); err != nil && s.Log != nil {
				s.Log.Warn("retention tick failed", "error", err)
			}
		}
	}
}
