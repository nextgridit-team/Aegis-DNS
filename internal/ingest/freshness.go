package ingest

import "time"

// Freshness is how current a feed's stored data is. It is a pure function of the feed's last
// successful sync, its refresh interval, its class and the clock — no timers, no reading of
// publisher-supplied fields, so the 24 h boundary is a test rather than a sleep (criterion 9).
type Freshness string

const (
	// NeverSynced is a registered feed that has no sync record at all (D57). It is its own
	// state: not fresh, not stale, and never rendered as either — there is nothing yet to be
	// stale.
	NeverSynced Freshness = "never_synced"
	// Fresh is within the feed's own refresh interval.
	Fresh Freshness = "fresh"
	// Warning is older than twice the refresh interval.
	Warning Freshness = "warning"
	// Critical is a phishing/malware-class feed older than 24 hours.
	Critical Freshness = "critical"
)

// criticalClasses are the classes whose staleness is a security problem rather than a
// tidiness one.
var criticalClasses = map[string]bool{
	"phishing": true,
	"malware":  true,
}

// criticalAge is the age at which a security-class feed is critical regardless of its refresh
// interval.
const criticalAge = 24 * time.Hour

// State computes the freshness of a feed. hasSync distinguishes "never synced" from "synced
// and now old", which is the distinction D57 requires and which a zero time cannot express.
//
// The worst state wins: a phishing feed with a one-hour refresh is a warning at two hours and
// critical at twenty-four.
func State(hasSync bool, lastSync time.Time, refreshEvery time.Duration, class string, now time.Time) Freshness {
	if !hasSync {
		return NeverSynced
	}
	age := now.Sub(lastSync)
	if criticalClasses[class] && age > criticalAge {
		return Critical
	}
	if refreshEvery > 0 && age > 2*refreshEvery {
		return Warning
	}
	return Fresh
}
