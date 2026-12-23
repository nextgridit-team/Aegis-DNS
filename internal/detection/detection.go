// Package detection is the runtime that feeds recorded queries to behavioural detectors
// and holds the state they keep, without unbounded memory.
//
// The boundaries this package holds, from docs/design/detection.md:
//
//   - Detection is observation, not enforcement. A detector produces evidence for an
//     operator; nothing here mutates policy, publishes rules, or reaches the answer
//     path. The resolver does not know this package exists, and the data-plane isolation
//     lint rule denies importing it from internal/dns.
//   - Detection is a management-plane consumer. The runtime reads rows the query-log
//     drain already committed, through the storage seam only. It never reads the unix
//     datagram socket, never subscribes to the event sink, and shares no lock with the
//     answer path's processes, so a pass — slow, stopped or faulted — cannot delay the
//     drain or the resolver.
//   - Bounded state. Every per-client or per-domain structure a detector keeps is built
//     through this package's StateFactory, so the cap, the least-recently-active
//     eviction rule and the counters are the runtime's own configuration and appear in
//     the status read. A client that queries random names shows up as an eviction count
//     beside the cap that was hit, never as memory that grows without limit.
//   - One pass does bounded work: at most one batch of rows and one cursor advance per
//     tick. Passes never queue up behind each other; a pass that cannot finish in its
//     interval is simply late on the next tick, and the lag is visible as cursor age in
//     the status read.
//
// A detector is a deterministic function from ordered records to candidate findings: it
// reads no clock (the pass hands it now), touches no store, and calls no other package.
// The clock being an argument is what makes window behaviour testable.
package detection

import (
	"context"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Record is one recorded query as a detector sees it: the row the drain wrote, minus the
// columns no planned detector reads. ClientID and ClientTag are the identity the
// resolver resolved at answer time; a record with no binding carries both empty, and a
// per-client detector skips it rather than treating "unbound" as one giant client.
type Record struct {
	ID        int64
	At        time.Time
	ClientID  string
	ClientTag string
	Name      string
	QType     uint16
	Rcode     int
	Action    string
	// RuleID is the policy rule that produced the action: the rule a block or an
	// override came from, empty for a plain forward. A detector reads it as
	// evidence of what answered, never as an instruction.
	RuleID string
}

// Descriptor names a detector and the state it keeps.
type Descriptor struct {
	// Name is the dotted detector name that appears in findings, e.g.
	// "tunnel.label_shape".
	Name string
	// Version names the detector logic and threshold set that produced its findings,
	// so a finding names the code that judged it.
	Version string
	// Window is the evaluation window the detector's state covers. The warm-up replay
	// reads this long a horizon, and a detector whose fed history is younger than its
	// window reads as warming in the status: a detector that cannot yet see its
	// baseline is a detector that would fire on ordinary traffic.
	Window time.Duration
}

// Detector is one behavioural test over recorded queries.
type Detector interface {
	// Describe names the detector, its version, and the state it keeps.
	Describe() Descriptor
	// Observe consumes one pass's records, in recorded order, and returns candidate
	// findings. It reads no clock, touches no store, and calls no other package:
	// everything it needs is in the arguments.
	Observe(batch []Record, now time.Time) []Candidate
	// Structures reports the bounded state the detector keeps, for the status read:
	// each structure's name, cap, current size, evictions and drops. The maps a detector
	// holds come from StateFactory, so the counters are the runtime's own.
	Structures() []Structure
}

// Candidate is one detector's proposal: a statement that one client's behaviour toward
// one domain crossed thresholds it can name. The runtime stamps Detector from the
// detector that produced it, so a candidate cannot misname its source.
//
// The lifecycle fields of a stored finding — id, occurrences, status, coverage — belong
// to the merge that stores findings, not to the detector that proposes one.
type Candidate struct {
	Detector string `json:"detector"`
	// DetectorVersion is stamped with the name, so a finding names the code that judged it.
	DetectorVersion string `json:"detector_version"`

	ClientID      string    `json:"client_id"`
	ClientTag     string    `json:"client_tag"`
	Domain        string    `json:"domain"`
	WindowSeconds int       `json:"window_seconds"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	// Severity is the operator-facing priority: low, medium or high.
	Severity string `json:"severity"`
	// Confidence is the evidence strength: low, medium or high — which threshold band
	// the measured values fell into.
	Confidence string     `json:"confidence"`
	Evidence   []Evidence `json:"evidence"`
}

// Evidence is one measured value with the threshold it crossed. A candidate that cannot
// name its numbers is decoration, and a band is checkable in a test.
type Evidence struct {
	Metric     string  `json:"metric"`
	Value      float64 `json:"value"`
	Threshold  float64 `json:"threshold"`
	Comparator string  `json:"comparator"`
	// Examples quotes a few of the values measured, when a number alone would not let an
	// operator judge it. They are parts of query names and the rule ids that blocked
	// them: outside data, never instructions, and never logged.
	Examples []string `json:"examples,omitempty"`
}

// Structure is one bounded structure a detector reported, as the status read shows it:
// the cap, how full it is, and what a full structure did. Evictions count entries removed
// to make room (a map at its cap); drops count records a full structure could not take
// (a saturated set), which the detector that keeps one reports itself.
type Structure struct {
	Name      string `json:"name"`
	Cap       int    `json:"cap"`
	Len       int    `json:"len"`
	Evictions int64  `json:"evictions"`
	Drops     int64  `json:"drops"`
}

// Learner is a detector whose baseline is longer than the replay after a restart can cover. The
// runtime stores what it learned with the read position and hands it back at start-up.
type Learner interface {
	Detector
	// Remember restores the stored rows, before the first record.
	Remember(rows []storage.MemoryRow)
	// Unsaved returns every change since the last Saved. A pass that fails to commit asks again.
	Unsaved() []storage.MemoryRow
	// Saved says that what Unsaved returned is stored.
	Saved()
	// Learning reports whether the baseline is still too young for the detector to raise.
	Learning() bool
}

// Enricher is a detector that supports other detectors' findings. It sees every candidate of a
// pass before they are stored, and may add evidence and raise confidence.
type Enricher interface {
	Enrich(raised []Candidate)
}

// MemoryStore reads what learners stored. *storage.Store satisfies it.
type MemoryStore interface {
	DetectionMemory(ctx context.Context, detector string) ([]storage.MemoryRow, error)
}

// Rows is the recorded-query read the pass needs. *storage.Store satisfies it.
type Rows interface {
	// RowsAfterID returns up to limit rows with id greater than after, in id order.
	RowsAfterID(ctx context.Context, after int64, limit int) ([]storage.QueryRow, error)
	// RowsAtOrBehind returns the newest limit rows with id at or below before and at no
	// older than since, in id order: the warm-up replay's source.
	RowsAtOrBehind(ctx context.Context, before int64, since time.Time, limit int) ([]storage.QueryRow, error)
}

// CursorStore is the durable read position the pass owns. *storage.Store satisfies it.
type CursorStore interface {
	// DetectionCursor returns the newest row id a committed pass processed; zero when
	// no pass has committed.
	DetectionCursor(ctx context.Context) (int64, error)
	// AdvanceDetectionCursor commits the position of a pass that stores no findings.
	AdvanceDetectionCursor(ctx context.Context, to int64) error
}

// FindingStore commits what a pass raised together with its read position, in one transaction.
// *storage.Store satisfies it.
type FindingStore interface {
	CommitFindingPass(ctx context.Context, p storage.FindingPass) error
}
