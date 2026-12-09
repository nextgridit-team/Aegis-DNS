package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	// OutcomeRefusedEmpty is a body that was read but yielded no names and refused content.
	// It is deliberately not fetch_failed: "the source is broken" and "the source
	// published something we will not act on" are different next actions for an operator.
	OutcomeRefusedEmpty Outcome = "refused_empty"
	// OutcomeTruncated is a body that arrived incomplete: the response declared more bytes
	// than it delivered, or a line-oriented body ended mid-line. Entries are preserved. It is
	// kept apart from fetch_failed because the source did answer, and apart from
	// parse_failed because the bytes that arrived may parse perfectly well — acting on the
	// surviving prefix is the error, not reading it.
	OutcomeTruncated Outcome = "truncated"
	// OutcomeError is a sync call that failed before it could form a verdict — the store, the
	// fetch machinery or the compile raised an error, so there is no per-feed answer to give.
	// It is not fetch_failed: that one says the source did not answer, and this one says we
	// could not ask.
	OutcomeError Outcome = "error"
)

// Outcomes is the closed set of values the outcome field can carry on the wire. The management
// API publishes this list as the SyncReport schema's enum, and a test compares the two, so a
// new verdict cannot reach a client without also being described to it. The list is the
// product's answer and not a suggestion: an operator branching on the value needs all of them
// written down somewhere that is not a source file.
func Outcomes() []string {
	return []string{
		string(OutcomeOK),
		string(OutcomeUnchanged),
		string(OutcomeFetchFailed),
		string(OutcomeParseFailed),
		string(OutcomeRefusedEmpty),
		string(OutcomeTruncated),
		string(OutcomeError),
	}
}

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
		outcome := OutcomeFetchFailed
		if errors.Is(ferr, ErrTruncated) {
			outcome = OutcomeTruncated
		}
		return s.recordFailure(ctx, feed, started, outcome, resp.Status, resp.Bytes, ferr)
	}
	if resp.NotModified {
		// The source answered "not since you last looked": nothing changed, and nothing is
		// written — the same treatment a matching digest gets.
		return Result{Outcome: OutcomeUnchanged}, nil
	}

	digest := digestOf(resp.Body)
	// A web server that answers a feed URL with a document is a broken source, not a list
	// that happens to contain junk names. The test is the body's first token, not a list of
	// known tags: every supported dialect is plain text whose first token is a name, an
	// address or a comment marker, so a body opening with '<' is markup — an error page, a
	// login wall, an XML envelope — whatever element happens to come first. Refusing it here
	// keeps the previous entries and gives the operator a parse verdict naming the cause
	// instead of a storage constraint error dressed up as an internal failure.
	if isMarkup(resp.Body) {
		return s.recordFailure(ctx, feed, started, OutcomeParseFailed, resp.Status, resp.Bytes,
			fmt.Errorf("body is markup, not a feed (its first non-space byte is '<'): refusing to parse it"))
	}
	// Completeness before parsing: a partial body is never evidence about a whole feed.
	if err := requireTerminatedLines(feed.Format, resp.Body); err != nil {
		return s.recordFailure(ctx, feed, started, OutcomeTruncated, resp.Status, resp.Bytes, err)
	}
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
				fmt.Errorf("entries=0 refused-content=%d comments=%d blanks=%d drops=%s: nothing in "+
					"the body states that the feed is empty, so the previous entries were kept",
					drops.Content(), drops.At(intelligence.DropComment), drops.At(intelligence.DropBlank), drops))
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
			parts = append(parts, fmt.Sprintf("redirect_collapsed=%d (a walled garden is answered NXDOMAIN)", n))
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

// isMarkup reports whether a body's first byte of content, after any leading whitespace and an
// optional byte-order mark, is '<'. Every supported dialect is a plain-text, line-oriented list:
// its first token is a name, an address or a comment marker. A body that opens with '<' is a
// markup document served where a feed was expected, and no dialect can parse it into a list.
// "Space" here is unicode.IsSpace, not the ASCII set: a no-break space, a vertical tab or a form
// feed before the tag is still leading whitespace, and an error page must not slip past the
// refusal because its first byte is spelled outside ASCII.
//
// Two other kinds of leading byte are stepped over, because a page is still a page when something
// is stuck in front of it and the alternative is the wrong verdict: a zero-width space or one of
// the other zero-width format characters (invisible, so nobody sees it was there), and a byte
// that is not text at all — a NUL, or the lead byte of a UTF-8 sequence the body never finished.
// Without that skip the first token is a corrupt token, the dialect reports one malformed line,
// and the operator is told the feed is empty when the truth is that an error page arrived with a
// byte in front of it.
func isMarkup(body []byte) bool {
	for len(body) > 0 {
		r, size := utf8.DecodeRune(body)
		switch {
		case r == utf8.RuneError && size == 1:
			// Not text. Judge what follows it rather than what it is.
			body = body[1:]
			continue
		case r == 0, r == '\ufeff', r == '\u200b', r == '\u200c', r == '\u200d', r == '\u2060', unicode.IsSpace(r):
			body = body[size:]
			continue
		}
		return r == '<'
	}
	return false
}

// requireTerminatedLines refuses a line-oriented body whose final line is not terminated.
// All three dialects are newline-delimited: hosts, adblock and RPZ documents are sequences
// of lines, and the adapters read them a line at a time. A body whose last line lacks the
// newline can be a complete document (a publisher that omits the final newline) or a
// prefix cut mid-line; there is no way to tell them apart, and the safe answer is the one
// that does not let the prefix replace the feed. The refusal is recorded as truncated, and
// the previous entries stay.
//
// The limit: a cut that lands exactly on a line boundary, on a response with no declared
// Content-Length and no chunked framing that fails, is indistinguishable from a complete
// body here. The fetch layer catches the declared-length and transport cases; this check is
// the remaining signal, not a checksum.
func requireTerminatedLines(format storage.Format, body []byte) error {
	if !lineDelimited(format) || len(body) == 0 || body[len(body)-1] == '\n' {
		return nil
	}
	return fmt.Errorf("body ends without a newline: %s feeds are newline-delimited, so the final line may be a cut-off prefix; refusing a partial feed", format)
}

// lineDelimited names the formats whose documents are newline-terminated lines. Every dialect
// this build parses is line-delimited, and so are the historical aliases a stored row can carry;
// a dialect no parser accepts never reaches here, because registration refuses it.
func lineDelimited(format storage.Format) bool {
	switch string(format) {
	case "", "auto", "hosts", "adblock", "adblockplus", "rpz":
		return true
	}
	return false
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
