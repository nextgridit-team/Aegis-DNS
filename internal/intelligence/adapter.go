package intelligence

import "errors"

// Source identifies the bytes an adapter is reading. An adapter is told this; it does
// not look it up, because D53 keeps the adapter away from storage.
type Source struct {
	// ID is the source's identifier, provided by the caller.
	ID string
	// Serial is the source's own serial for these bytes (ETag, digest, SOA serial).
	// Every entry carries it, so an entry can be traced to its fetch without a join.
	Serial string
}

// ErrUnparsable is what an adapter returns when it cannot read a body at all — the bytes are
// not the format it speaks, and it has no counts to report. An adapter must never answer
// "no entries" for a body it could not read: an absence is not evidence, and a later stage
// empties a feed only in response to a positive, counted statement (D58).
var ErrUnparsable = errors.New("intelligence: the body is not in this adapter's format")

// Adapter is a streaming reader of normalized entries.
//
// Next returns io.EOF when the source is exhausted, and then — or until then, since the
// counts are monotone — Drops is complete. Streamed rather than returned as a slice
// because the scale target is a one-million-entry list, and because a caller that can
// take one entry at a time can compile as it reads.
type Adapter interface {
	// Next returns the next entry, or io.EOF at the end of the source. A non-EOF error
	// means the source could not be read, which is a fetch-side failure, not a drop.
	Next() (Entry, error)
	// Drops reports discarded source lines by reason.
	Drops() Drops
}
