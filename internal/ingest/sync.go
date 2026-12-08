package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// AdapterFactory builds a streaming adapter over a source body for a feed. It is a function
// rather than a switch inside Sync so the format list grows in one place (the format
// registry) and this package stays free of per-format knowledge.
type AdapterFactory func(feed storage.Feed, body io.Reader) (intelligence.Adapter, error)

// Outcome of one Sync call, beyond what storage records.
type Outcome string

const (
	// OutcomeOK is a fetch that was applied.
	OutcomeOK Outcome = "ok"
	// OutcomeUnchanged is a 304 or a digest match: nothing changed and nothing was written.
	OutcomeUnchanged Outcome = "unchanged"
	// OutcomeFetchFailed is a fetch that produced no usable body. Entries are preserved.
	OutcomeFetchFailed Outcome = "fetch_failed"
	// OutcomeParseFailed is a body the adapter could not parse. Entries are preserved — new
	// data being bad must never destroy good data.
	OutcomeParseFailed Outcome = "parse_failed"
	// OutcomeRefusedEmpty is a body that was read but yielded no names and refused content
	// (D58). It is deliberately not fetch_failed: "the source is broken" and "the source
	// published something we will not act on" are different next actions for an operator.
	OutcomeRefusedEmpty Outcome = "refused_empty"
)

// Result reports what a sync did.
type Result struct {
	Outcome        Outcome
	SyncID         int64
	EntriesWritten int
	EntriesDeleted int
	EntryCount     int
	DropCount      uint64
	// Detail is the error text recorded on the sync row, empty on success.
	Detail string
}

// Syncer runs one feed's sync: fetch, digest, adapter, entries, record.
type Syncer struct {
	store    *storage.Store
	fetcher  *Fetcher
	adapters AdapterFactory
	now      func() time.Time
}

// NewSyncer wires a syncer. now defaults to the wall clock in UTC; tests inject one.
func NewSyncer(store *storage.Store, fetcher *Fetcher, adapters AdapterFactory, now func() time.Time) *Syncer {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Syncer{store: store, fetcher: fetcher, adapters: adapters, now: now}
}

// Sync performs one sync of one feed.
//
// Failure discipline (D57): a fetch failure and a parse failure both record a failed sync and
// both leave the feed's stored entries exactly as they were. Only a successfully parsed body
// changes entries, and only a parsed body that is genuinely empty (an empty list) empties
// them.
func (s *Syncer) Sync(ctx context.Context, feed storage.Feed) (Result, error) {
	started := s.now()
	etag, lastModified, err := s.store.SyncConditions(ctx, feed.ID)
	if err != nil {
		return Result{}, err
	}

	resp, ferr := s.fetcher.Fetch(ctx, feed.URL, Conditions{ETag: etag, LastModified: lastModified})
	if ferr != nil {
		return s.recordFailure(ctx, feed, started, OutcomeFetchFailed, resp.Status, resp.Bytes, ferr)
	}
	if resp.NotModified {
		// The source answered "not since you last looked": nothing changed, and nothing is
		// written — the same treatment a matching digest gets.
		return Result{Outcome: OutcomeUnchanged}, nil
	}

	digest := digestOf(resp.Body)
	adapter, aerr := s.adapters(feed, bytesReader(resp.Body))
	if aerr != nil {
		return s.recordFailure(ctx, feed, started, OutcomeParseFailed, resp.Status, resp.Bytes, aerr)
	}

	var entries []storage.Entry
	for {
		e, err := adapter.Next()
		if err != nil {
			if err == io.EOF {
				break
			}
			return s.recordFailure(ctx, feed, started, OutcomeParseFailed, resp.Status, resp.Bytes, err)
		}
		entries = append(entries, storage.Entry{
			Pattern:      e.Pattern,
			Match:        e.Match.String(),
			Action:       e.Action.String(),
			Sink:         e.Sink,
			SourceSerial: e.Serial,
		})
	}
	drops := adapter.Drops()
	// Criterion 8: what the adapter could not honour but did not drop is recorded on the sync
	// row, so an operator can see that the answer differs from what the list asked for.
	detail := syncDetail(adapter)

	// D58 — emptiness is a statement, and only the adapter can make it. This stage reads the
	// counts the adapter reported; it never re-derives them, and it never treats "no entries"
	// as evidence by itself. A feed is emptied only on a positive, counted statement from the
	// stage before this one: no entries, no refused content, and either an explicit comment
	// saying the list is empty or no document at all. A body that yielded refused content, or
	// that was nothing but blank space, states nothing — those are refused and the previous
	// entries stay. The order matters: content first, because a body that refused content is
	// never an empty document however many comments it carries.
	//
	// Reachability, because it changes what the rule means to an operator: through the fetch
	// path the only body that clears a feed is one with no names and at least one comment —
	// zero bytes is a fetch failure at the layer above, and a body of nothing but blank space
	// is refused here. So the instruction is "to clear a feed, publish a comment and no
	// names", and a source whose empty-list convention is a bare newline can never clear its
	// entries. That is the safe direction: a source that cannot say "empty" leaves the last
	// good data in place. The zero-entry, zero-drop arm below is kept for a direct
	// ApplySync caller that never went through the fetch path.
	if len(entries) == 0 {
		refuse := drops.Content() > 0 || (drops.At(intelligence.DropComment) == 0 && drops.At(intelligence.DropBlank) > 0)
		if refuse {
			return s.recordFailure(ctx, feed, started, OutcomeRefusedEmpty, resp.Status, resp.Bytes,
				fmt.Errorf("entries=0 refused-content=%d comments=%d blanks=%d: the body did not "+
					"state that the feed is empty, so the previous entries were kept",
					drops.Content(), drops.At(intelligence.DropComment), drops.At(intelligence.DropBlank)))
		}
	}

	finished := s.now()
	res, err := s.store.ApplySync(ctx, feed.ID, storage.SyncInput{
		StartedAt:    started,
		FinishedAt:   finished,
		HTTPStatus:   resp.Status,
		Bytes:        resp.Bytes,
		Digest:       digest,
		ETag:         resp.ETag,
		LastModified: resp.LastModified,
		Entries:      entries,
		DropCount:    drops.Total(),
		Detail:       detail,
	})
	if err != nil {
		return Result{}, err
	}
	if res.Unchanged {
		return Result{Outcome: OutcomeUnchanged}, nil
	}
	return Result{
		Outcome:        OutcomeOK,
		SyncID:         res.SyncID,
		EntriesWritten: res.EntriesWritten,
		EntriesDeleted: res.EntriesDeleted,
		EntryCount:     len(entries),
		DropCount:      drops.Total(),
	}, nil
}

// recordFailure writes the failed sync row and reports the outcome. It never touches entries:
// that is the whole point of the separate path.
func (s *Syncer) recordFailure(ctx context.Context, feed storage.Feed, started time.Time, outcome Outcome, status int, bytes int64, cause error) (Result, error) {
	// The failure is recorded on a context that outlives the fetch: the very reason we are
	// here is usually that ctx expired, and the history write must not be collateral damage.
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	id, err := s.store.RecordSyncFailure(recCtx, feed.ID, storage.Failure{
		StartedAt:  started,
		FinishedAt: s.now(),
		Outcome:    string(outcome),
		HTTPStatus: status,
		Bytes:      bytes,
		Detail:     cause.Error(),
	})
	if err != nil {
		return Result{}, err
	}
	return Result{Outcome: outcome, SyncID: id, Detail: cause.Error()}, nil
}

// syncDetail renders what an adapter could not honour but did not drop. It reads the adapter's
// own reports rather than re-deriving them, the same rule the drop counts follow.
func syncDetail(a intelligence.Adapter) string {
	var parts []string
	if w, ok := a.(interface{ Warnings() intelligence.Warnings }); ok {
		if n := w.Warnings().RedirectCollapsed; n > 0 {
			parts = append(parts, fmt.Sprintf("redirect_collapsed=%d (a walled garden is answered NXDOMAIN in M2)", n))
		}
	}
	if m, ok := a.(interface{ UnknownModifiers() []string }); ok {
		if mods := m.UnknownModifiers(); len(mods) > 0 {
			parts = append(parts, "unknown_modifiers="+strings.Join(mods, "|"))
		}
	}
	return strings.Join(parts, " ")
}

func digestOf(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func bytesReader(b []byte) io.Reader { return &sliceReader{b: b} }

// sliceReader avoids importing bytes for one call site; it reads a byte slice once.
type sliceReader struct{ b []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// NewHostsAdapter is the adapter factory entry for the hosts format, so a caller can build a
// Syncer without knowing which adapter the format maps to.
func NewHostsAdapter(feed storage.Feed, body io.Reader) (intelligence.Adapter, error) {
	if feed.Format != storage.FormatHosts {
		return nil, fmt.Errorf("ingest: no adapter for format %q", feed.Format)
	}
	return intelligence.NewHosts(body, intelligence.Source{ID: feed.Name, Serial: feed.URL}), nil
}
