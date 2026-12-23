package detection

// One finding for new domains that begin together.
//
// A service often has several domains. Each of them alone would raise a finding, and an operator
// would answer the same question once for each. So the earliest one that raises speaks for those
// that began within a quarter of an hour after it, and its evidence names them.
//
// Which one speaks is worked out again at every lookup, from what is stored and what the replay
// after a restart brings back. The same traffic therefore always gives the same finding, and a
// mark on it holds. When the speaker is no longer asked for, the next one raises for itself.

import (
	"cmp"
	"math/bits"
	"slices"
	"strings"
	"time"
)

const (
	// groupSeconds is how long after the first domain of a group another one may begin.
	groupSeconds = int64(15 * time.Minute / time.Second)
	// groupKept is how many new domains are kept for a client. A client with more loses the one
	// it has not asked for the longest, and may raise a finding too many.
	groupKept = 32
	// groupExamples is how many of the others a finding quotes.
	groupExamples = 10
)

// started is a new domain a client asks for: its hash, the first lookup anybody made, and this
// client's last.
type started struct {
	arrival
	hash string
	last int64
}

// begin keeps a new domain with the others of its client, the earliest first.
func (d *Destination) begin(recent *lastHours, s started) {
	if i := slices.IndexFunc(recent.started, func(o started) bool { return o.hash == s.hash }); i >= 0 {
		recent.started[i].last = max(recent.started[i].last, s.last)
		return
	}
	if len(recent.started) == groupKept {
		stalest := 0
		for i, o := range recent.started {
			if o.last < recent.started[stalest].last {
				stalest = i
			}
		}
		recent.started = slices.Delete(recent.started, stalest, stalest+1)
		d.crowded++
	}
	s.domain = strings.Clone(s.domain)
	i, _ := slices.BinarySearchFunc(recent.started, s, func(a, b started) int {
		return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.domain, b.domain))
	})
	recent.started = slices.Insert(recent.started, i, s)
}

// asker is a client with what is known of it: its key, its past and its last hours.
type asker struct {
	id     string
	past   *clientPast
	recent *lastHours
}

// speaks reports whether a domain that raises does so for itself. before is the client's
// previous lookup of it.
func (d *Destination) speaks(by asker, hash string, now, before int64) bool {
	var speaker *started
	for i := range by.recent.started {
		s := &by.recent.started[i]
		if s.hash != hash && !d.raises(by, s, now, before) {
			continue
		}
		if speaker == nil || s.at-speaker.at > groupSeconds {
			speaker = s
		}
		if s.hash == hash {
			return speaker == s
		}
	}
	return true
}

// raises reports whether another domain of the client raises too. One that is an hour short
// counts while it keeps up with the domain in question: the two are asked for side by side, and
// which of them comes first in the hour is chance.
func (d *Destination) raises(by asker, s *started, now, before int64) bool {
	past, known := d.known(s.hash)
	use, used := d.uses.peek(by.id + s.hash)
	if !known || !used || !d.isNew(&past, now) || now-use.last >= daySeconds {
		return false
	}
	h := d.hours(by.past, &past, &use)
	return h.reach(d.cfg.MinHours) || h.reach(d.cfg.MinHours-1) && use.last >= before-groupSeconds
}

// together returns the client's other new domains that began close to one and are still asked
// for, those asked for in the most hours first.
func (d *Destination) together(id, hash string, now int64) (names []string, hashes []string) {
	recent, ok := d.recent.peek(id)
	at := slices.IndexFunc(recent.started, func(s started) bool { return s.hash == hash })
	if !ok || at < 0 {
		return nil, nil
	}
	type other struct {
		started
		hours int
	}
	var others []other
	for _, s := range recent.started {
		use, used := d.uses.peek(id + s.hash)
		if s.hash == hash || !used || now-use.last >= daySeconds || max(s.at-recent.started[at].at, recent.started[at].at-s.at) > groupSeconds {
			continue
		}
		others = append(others, other{s, bits.OnesCount32(use.asked.until(now / hourSeconds))})
	}
	slices.SortStableFunc(others, func(a, b other) int { return cmp.Compare(b.hours, a.hours) })
	for _, o := range others {
		names, hashes = append(names, o.domain), append(hashes, o.hash)
	}
	return names, hashes
}

// group is the evidence that other domains began together with one, if any did.
func (d *Destination) group(id, hash string, now int64) []Evidence {
	names, _ := d.together(id, hash, now)
	if len(names) == 0 {
		return nil
	}
	return []Evidence{{
		Metric: "new_domains_together", Value: float64(len(names) + 1), Threshold: 2, Comparator: ">=",
		Examples: names[:min(len(names), groupExamples)],
	}}
}
