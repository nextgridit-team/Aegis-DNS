// Package drain is the management-plane half of the query-log handoff: it takes the records
// the data plane queued and writes them to query_log in batches, one transaction per batch.
//
// It lives in its own package, one level below internal/querylog, for one reason: it links
// storage, and the data plane must not — not directly, not transitively. The shipped
// binary imports internal/querylog; only the management plane imports this.
package drain

import (
	"context"
	"log/slog"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/dns"
	"github.com/nextgridit-team/aegis-dns/internal/querylog"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Recorder is the storage seam: one call, one transaction, the whole batch or none of it.
type Recorder interface {
	RecordQueries(ctx context.Context, rows []storage.QueryRow) (int, error)
}

// Defaults are the shipped bounds. The config's limits.query_log_* fields carry them; these
// keep a zero Options from writing one row per transaction forever.
const (
	DefaultBatch    = 256
	DefaultFlush    = 100 * time.Millisecond
	DefaultDeadline = 5 * time.Second
)

// Options is what the drainer needs. Everything has a default except the two dependencies.
type Options struct {
	Sink     *querylog.Sink
	Recorder Recorder
	Batch    int
	Flush    time.Duration
	Deadline time.Duration
	Log      *slog.Logger
}

func (o *Options) normalise() {
	if o.Batch < 1 {
		o.Batch = DefaultBatch
	}
	if o.Flush <= 0 {
		o.Flush = DefaultFlush
	}
	if o.Deadline <= 0 {
		o.Deadline = DefaultDeadline
	}
}

// Run drains until ctx is cancelled, then drains what fits inside the deadline and counts the
// rest as dropped. It never waits past the deadline: a shutdown that blocks on a slow database
// is the same failure as a query blocked on one.
func Run(ctx context.Context, o Options) {
	if o.Sink == nil || o.Recorder == nil {
		return
	}
	o.normalise()
	records := o.Sink.Records()
	batch := make([]storage.QueryRow, 0, o.Batch)
	ticker := time.NewTicker(o.Flush)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		// The write gets its own context: a cancelled parent must not turn a batch already
		// taken off the channel into silence, and the deadline is enforced by the shutdown
		// path, not by this call.
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.Deadline)
		n, err := o.Recorder.RecordQueries(writeCtx, batch)
		cancel()
		if err != nil {
			// The rows are gone either way: count them as dropped rather than pretend a
			// failed write was a recorded query.
			o.Sink.AddDropped(uint64(len(batch) - n))
			if o.Log != nil {
				o.Log.Warn("query log batch failed", "rows", len(batch), "written", n, "err", err)
			}
		}
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			drainUntilDeadline(&o, records, &batch, flush)
			return
		case ev := <-records:
			batch = append(batch, toRow(ev))
			if len(batch) >= o.Batch {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// drainUntilDeadline takes what it can before the deadline expires, then counts whatever is
// still queued as dropped. Both halves are deliberate: a query answered before shutdown is a
// query the log owes a row for, and a query the log cannot write in time is a recorded drop,
// not a hang.
func drainUntilDeadline(o *Options, records <-chan dns.QueryEvent, batch *[]storage.QueryRow, flush func()) {
	deadline := time.Now().Add(o.Deadline)
	for time.Now().Before(deadline) {
		select {
		case ev, ok := <-records:
			if !ok {
				flush()
				return
			}
			*batch = append(*batch, toRow(ev))
			if len(*batch) >= o.Batch {
				flush()
			}
		default:
			// Nothing is queued this instant and the data plane has stopped producing, so
			// the drain is complete: what was queued has been written.
			flush()
			return
		}
	}
	// The deadline expired with records still queued. They are counted, not waited for.
	flush()
	for {
		select {
		case <-records:
			o.Sink.AddDropped(1)
		default:
			return
		}
	}
}

// toRow is the one place a data-plane fact becomes a storage row. The fields are copied, never
// reinterpreted: what the answer path recorded is what Stats aggregates.
func toRow(ev dns.QueryEvent) storage.QueryRow {
	return storage.QueryRow{
		At:         ev.At,
		ClientTag:  ev.ClientTag,
		ClientID:   ev.ClientID,
		Name:       ev.Name,
		QType:      ev.QType,
		Rcode:      ev.Rcode,
		Action:     ev.Action.String(),
		RuleID:     ev.RuleID,
		Generation: ev.Generation,
		Upstream:   ev.Upstream,
		ElapsedUS:  ev.Elapsed.Microseconds(),
	}
}
