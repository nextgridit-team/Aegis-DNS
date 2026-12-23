package detection

// The second question of the new-destination detector: does a client bring in far more new
// domains than it ever does, in a short time?
//
// What is counted is not domains but separate five-minute periods with at least one. A page that
// loads content from thirty places fills one period; a program that works through a list, or a
// person who reads for an hour, fills many. The client's own earlier days then say whether that
// is usual for it: a mail server or a researcher does it often.
//
// A period in which the client also asked for a domain it knows does not count. A person who
// reads for an hour goes back to a search page between two sites; a program does not. While the
// detector learns no domain is new, so each one makes its own period usual and none counts.

import (
	"math/bits"
	"slices"
	"strings"
	"time"
)

const (
	// burstPeriod is the length of one period, and burstSpan the time over which they are
	// counted: 24 periods.
	burstPeriod = 5 * time.Minute
	burstSpan   = maskBits * burstPeriod

	periodSeconds = int64(burstPeriod / time.Second)
	spanSeconds   = int64(burstSpan / time.Second)

	// burstRatio is how many times its usual busiest span a client must reach.
	burstRatio = 3
	// burstExamples is how many domains a finding quotes.
	burstExamples = 3
)

// lastHours is what is kept of a client's last two hours in memory only. The replay after a
// restart brings the periods back, but not the examples.
type lastHours struct {
	usual    recentMask // the periods with a lookup for a domain that was not new
	examples []string   // the last domains it brought in, newest first
}

// burst counts a domain nobody asked for before, and judges the client by it.
func (d *Destination) burst(r Record, domain string, recent *lastHours, client *clientPast) (Candidate, bool) {
	at := r.At.Unix()
	if len(recent.examples) == burstExamples {
		recent.examples = slices.Delete(recent.examples, burstExamples-1, burstExamples)
	}
	recent.examples = slices.Insert(recent.examples, 0, strings.Clone(domain))

	client.countPeriods(at)
	now := at / periodSeconds
	alone := recentMask{Last: now, Bits: client.Fresh.until(now) &^ recent.usual.until(now)}
	periods, usual := bits.OnesCount32(alone.Bits), client.usualPeriods(at)
	if periods < d.cfg.MinPeriods || periods < burstRatio*usual || !d.knows(client, at) {
		return Candidate{}, false
	}
	// A client restored from rows of version 1 has a past, but its periods were not counted.
	if at-client.Counted < int64(d.cfg.Learning/time.Second) {
		return Candidate{}, false
	}
	return Candidate{
		ClientID: r.ClientID, ClientTag: r.ClientTag,
		WindowSeconds: int(burstSpan / time.Second),
		FirstSeen:     alone.oldest(periodSeconds), LastSeen: r.At,
		Severity: "low", Confidence: "low",
		Evidence: []Evidence{
			{Metric: "new_domain_periods", Value: float64(periods), Threshold: float64(d.cfg.MinPeriods), Comparator: ">=", Examples: slices.Clone(recent.examples)},
			{Metric: "times_usual", Value: float64(periods) / float64(max(usual, 1)), Threshold: burstRatio, Comparator: ">="},
		},
	}, true
}

// countPeriods marks the period of a new domain and keeps the day's highest count of two hours.
func (c *clientPast) countPeriods(at int64) {
	c.Fresh.mark(at / periodSeconds)
	n := bits.OnesCount32(c.Fresh.until(at / periodSeconds))
	if back := c.LastDay - dayNumber(at); back < pastDays {
		c.Busiest[back] = max(c.Busiest[back], uint8(n)) // #nosec G115 -- at most maskBits
	}
}

// usualPeriods is the highest count on the client's second busiest earlier day. One odd day is
// not a habit, and must not hide the next one.
func (c *clientPast) usualPeriods(at int64) int {
	var first, second uint8
	for _, n := range c.Busiest[c.since(at-spanSeconds):] {
		if n > first {
			first, second = n, first
			continue
		}
		second = max(second, n)
	}
	return int(second)
}

// oldest is the beginning of the earliest marked interval of a length in seconds.
func (m recentMask) oldest(length int64) time.Time {
	return time.Unix((m.Last-int64(max(bits.Len32(m.Bits), 1))+1)*length, 0).UTC()
}
