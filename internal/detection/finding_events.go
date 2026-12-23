package detection

// What a committed pass announces on the event bus, and the gate that keeps finding.updated
// bounded per finding. The payloads are this package's own structures, as the design states
// ("payload the producer's own structure"), and the closed payload is the one the triage
// service already publishes for an operator's close — one struct, both reasons, so the two
// writers cannot drift apart on the wire.

import (
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// Publisher is the bus seam, the same shape the expiry and retention sweeps hold.
// *events.Bus satisfies it.
type Publisher interface {
	Publish(typ string, payload any) (events.Event, error)
}

// FindingRaisedEvent is the payload of finding.raised: a new finding opened. It carries what
// an operator needs to judge it without another read — what judged it, whom it is about, how
// bad, the numbers that crossed, and when the behaviour started.
type FindingRaisedEvent struct {
	ID              string                    `json:"id"`
	Detector        string                    `json:"detector"`
	DetectorVersion string                    `json:"detector_version"`
	ClientID        string                    `json:"client_id"`
	ClientTag       string                    `json:"client_tag,omitempty"`
	Domain          string                    `json:"domain"`
	Severity        string                    `json:"severity"`
	Confidence      string                    `json:"confidence"`
	Evidence        []storage.FindingEvidence `json:"evidence"`
	FirstSeen       time.Time                 `json:"first_seen"`
}

// FindingUpdatedEvent is the payload of finding.updated: a live finding's behaviour
// continued. Occurrences is the count after the merge, Severity the severity that stands
// after it, LastSeen the newest behaviour the finding spans.
type FindingUpdatedEvent struct {
	ID          string    `json:"id"`
	Occurrences int       `json:"occurrences"`
	Severity    string    `json:"severity"`
	LastSeen    time.Time `json:"last_seen"`
}

// FindingClosedEvent is the payload of finding.closed: which finding ended, why — quiet or
// operator — and when. The quiet reason is published by the detection pass that closes a
// finding after an interval with no repeats; the operator reason by the triage service, the
// moment a decision lands.
type FindingClosedEvent struct {
	ID     string    `json:"id"`
	Reason string    `json:"reason"`
	Closed time.Time `json:"closed_at"`
}

// updateGateCap bounds the update gate's map. It holds one entry per finding updated inside
// the window, and findings are per client, detector and domain, so the bound is stated apart
// from the per-client caps: twice the default client cap, evicting least-recently-published
// first and counting the evictions, so a deployment with more live findings than the cap
// loses rate memory for the coldest ids, never bounded-state discipline.
const updateGateCap = 8192

// updateGate rate-limits finding.updated per finding: at most one event per finding per
// window, over a bounded map. It belongs to the pass goroutine alone, like the loss log; the
// status read goes through the snapshot the pass writes between passes.
type updateGate struct {
	window     time.Duration
	last       *Bounded[time.Time]
	suppressed int64
}

func newUpdateGate(window time.Duration) *updateGate {
	return &updateGate{
		window: window,
		last:   newBounded[time.Time]("finding_update_events", updateGateCap),
	}
}

// allow reports whether this finding may publish an update now, recording the moment when it
// does. A refused check does not refresh the entry's recency: a finding the window keeps
// refusing stays where it is in the eviction order, so repeated checks cannot keep a dead
// entry warm.
func (g *updateGate) allow(id string, now time.Time) bool {
	if last, ok := g.last.peek(id); ok && now.Sub(last) < g.window {
		g.suppressed++
		return false
	}
	g.last.Entry(id, func() time.Time { return now })
	return true
}

// UpdateGateStatus is the finding.updated rate limiter as the status read shows it: the
// window it enforces, the bounded map it keeps, and what it refused. Suppressed counts the
// updates the window refused since start-up; evictions the entries the full map removed to
// make room.
type UpdateGateStatus struct {
	WindowSeconds int64 `json:"window_seconds"`
	Cap           int   `json:"cap"`
	Len           int   `json:"len"`
	Evictions     int64 `json:"evictions"`
	Suppressed    int64 `json:"suppressed"`
}

// snapshotGate copies the gate's report for the status read. It runs on the pass goroutine,
// which is the only one that touches the gate's map; the copy is what Status reads.
func (r *Runtime) snapshotGate() {
	rep := UpdateGateStatus{Cap: updateGateCap}
	if r.Config.UpdateEventWindow > 0 {
		rep.WindowSeconds = int64(r.Config.UpdateEventWindow / time.Second)
	}
	if r.updates != nil {
		rep.Len = r.updates.last.Len()
		rep.Evictions = r.updates.last.Evictions()
		rep.Suppressed = r.updates.suppressed
	}
	r.mu.Lock()
	r.updateGateReport = rep
	r.mu.Unlock()
}

// announce publishes what one committed pass changed. A delivery problem is logged and
// forgotten: the pass's transaction is the record, and a reader that misses an event still
// finds the finding in the listing. It returns how many updates the gate refused, for the
// pass's own status. The gate is built on first use so a runtime wired without a publisher
// holds no state it would never use.
func (r *Runtime) announce(res storage.FindingPassResult, at time.Time) (suppressed int) {
	if r.Events == nil {
		return 0
	}
	if r.updates == nil {
		r.updates = newUpdateGate(r.Config.UpdateEventWindow)
	}
	for _, row := range res.Opened {
		r.publish(events.TypeFindingRaised, FindingRaisedEvent{
			ID: row.ID, Detector: row.Detector, DetectorVersion: row.DetectorVersion,
			ClientID: row.ClientID, ClientTag: row.ClientTag, Domain: row.Domain,
			Severity: row.Severity, Confidence: row.Confidence,
			Evidence: row.Evidence, FirstSeen: row.FirstSeen,
		})
	}
	for _, u := range res.Updated {
		if !r.updates.allow(u.ID, at) {
			suppressed++
			continue
		}
		r.publish(events.TypeFindingUpdated, FindingUpdatedEvent{
			ID: u.ID, Occurrences: u.Occurrences, Severity: u.Severity, LastSeen: u.LastSeen,
		})
	}
	for _, id := range res.Closed {
		r.publish(events.TypeFindingClosed, FindingClosedEvent{
			ID: id, Reason: storage.CloseReasonQuiet, Closed: at,
		})
	}
	return suppressed
}

// publish puts one fact on the bus. A publisher that refuses does not fail the pass: the
// finding is stored whatever the bus does with the announcement, and the fault is a line in
// the log an operator reads, not a pass that retries forever.
func (r *Runtime) publish(typ string, payload any) {
	if _, err := r.Events.Publish(typ, payload); err != nil {
		r.log().Warn("detection pass could not announce a finding", "type", typ, "err", err)
	}
}
