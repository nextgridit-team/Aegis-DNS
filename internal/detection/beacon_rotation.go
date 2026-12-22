package detection

// A beacon that rotates: one schedule, a different name for each contact.
//
// No single name is regular then, but the client's contacts taken together are. Taking all of
// them together would drown the schedule in ordinary traffic, so only names that nobody else in
// the deployment asks for are read, and of those only the few this client keeps returning to.
//
// It does not raise when several of the names are asked for together at each beat, which is a
// feed reader or a page, when all of them belong to one registrable domain, or when one of them
// keeps a schedule by itself: that is a service with several endpoints, or a beacon that the
// single-name measure already covers.
//
// The finding is about the client, so its domain is empty and the names are in the evidence.

import (
	"hash/maphash"
	"slices"
	"strings"
	"time"
)

const (
	// rotationHistory is how many times MinSamples of contacts are kept per client. Names
	// asked for only once take up room among them.
	rotationHistory = 4
	// rotationReturns is how many contacts make a name one the client returns to.
	rotationReturns = 3
	// rotationNames is the most names one schedule may be spread over.
	rotationNames = 8
	// rotationSites is how many registrable domains the names must belong to.
	rotationSites = 2
	// rotationTogetherPercent is the share of beats with several names from which they read
	// as one page or program rather than a choice between names.
	rotationTogetherPercent = 10
	// rotationRegularPercent is the least share of intervals that must fit. It is stricter
	// than for one name, because contacts at random moments fit well by chance now and then,
	// and choosing among a client's names gives chance more to choose from.
	rotationRegularPercent = 85
)

// ownLog is one client's recent contacts with names that only it asked for, oldest first.
type ownLog struct {
	contacts []ownContact
}

type ownContact struct {
	name string
	site uint64
	at   int64 // Unix nanoseconds
}

// rotatingName is one name of a possible rotation.
type rotatingName struct {
	name  string
	site  uint64
	count int
}

// rotation records one lookup and measures the client's own names together.
func (d *Beacon) rotation(r Record, name, domain string) (Candidate, bool) {
	if !d.onlyAsker(name) {
		return Candidate{}, false
	}
	log := d.own.Entry(r.ClientID, func() ownLog { return ownLog{} })
	log.add(ownContact{name: name, site: maphash.String(d.seed, domain), at: r.At.UnixNano()}, d.cfg)
	if len(log.contacts) <= d.cfg.MinSamples || !log.returns(name) { // most names stop here
		return Candidate{}, false
	}
	names := d.returnedTo(log)
	if len(names) < rotationSites || len(names) > rotationNames || !severalSites(names) {
		return Candidate{}, false
	}
	beat, ok := d.sharedSchedule(log, names)
	if !ok || d.anyRegular(r.ClientID, names) {
		return Candidate{}, false
	}
	c := d.candidate(r, "", beat, d.allNew(names))
	i := slices.IndexFunc(c.Evidence, func(e Evidence) bool { return e.Metric == "regular_percent" })
	c.Evidence[i].Threshold = d.rotationPercent()
	c.Evidence = append(c.Evidence, Evidence{
		Metric: "rotating_names", Value: float64(len(names)), Threshold: rotationSites, Comparator: ">=", Examples: quoteNames(names)})
	return c, true
}

// sharedSchedule measures the contacts with all the names together and reports whether they keep
// a schedule, one name at a time.
func (d *Beacon) sharedSchedule(log *ownLog, names []rotatingName) (beatMeasure, bool) {
	beats, together := log.beats(names)
	if len(beats) <= d.cfg.MinSamples || 100*together > rotationTogetherPercent*len(beats) {
		return beatMeasure{}, false
	}
	fit := fitSchedule(beats)
	first, last := beats[0], beats[len(beats)-1]
	beat := beatMeasure{
		samples: len(beats) - 1, usual: fit.usual, regularPercent: fit.percent, jitter: fit.jitter,
		since: first, last: last, duration: time.Duration(last - first),
	}
	return beat, fit.percent >= d.rotationPercent() && beat.duration >= d.cfg.MinDuration
}

// rotationPercent is the share of intervals a rotation must fit.
func (d *Beacon) rotationPercent() float64 {
	return float64(max(d.cfg.MinRegularPercent, rotationRegularPercent))
}

// onlyAsker reports whether at most one client asked for the name lately.
func (d *Beacon) onlyAsker(name string) bool {
	use, ok := d.names.peek(name)
	return ok && len(use.clients) <= 1
}

// add appends a contact unless it repeats the last one, and forgets those outside the window.
func (l *ownLog) add(c ownContact, cfg BeaconConfig) {
	if n := len(l.contacts); n > 0 {
		last := l.contacts[n-1]
		if c.at < last.at || (c.name == last.name && time.Duration(c.at-last.at) < beaconBurst) {
			return
		}
	}
	old := 0
	for old < len(l.contacts) && time.Duration(c.at-l.contacts[old].at) > cfg.Window {
		old++
	}
	if len(l.contacts)-old == min(rotationHistory*cfg.MinSamples, beaconHistory*maxBeaconSamples) {
		old++
	}
	l.contacts = append(slices.Delete(l.contacts, 0, old), c)
}

// returns reports whether the client keeps coming back to a name.
func (l *ownLog) returns(name string) bool {
	count := 0
	for _, c := range l.contacts {
		if c.name == name {
			count++
		}
	}
	return count >= rotationReturns
}

// returnedTo lists the names the client asked for repeatedly and still nobody else did.
func (d *Beacon) returnedTo(l *ownLog) []rotatingName {
	all := make([]rotatingName, 0, rotationNames)
	for _, c := range l.contacts {
		i := slices.IndexFunc(all, func(n rotatingName) bool { return n.name == c.name })
		if i < 0 {
			all = append(all, rotatingName{name: c.name, site: c.site})
			i = len(all) - 1
		}
		all[i].count++
	}
	return slices.DeleteFunc(all, func(n rotatingName) bool { return n.count < rotationReturns || !d.onlyAsker(n.name) })
}

func severalSites(names []rotatingName) bool {
	return slices.ContainsFunc(names, func(n rotatingName) bool { return n.site != names[0].site })
}

func contains(names []rotatingName, name string) bool {
	return slices.ContainsFunc(names, func(n rotatingName) bool { return n.name == name })
}

// beats returns the times the client contacted any of the names since it last slept, and how
// many of those beats held more than one name.
func (l *ownLog) beats(names []rotatingName) (beats []int64, together int) {
	beats = make([]int64, 0, len(l.contacts))
	var last ownContact
	counted := false
	for _, c := range l.contacts {
		if !contains(names, c.name) {
			continue
		}
		if len(beats) > 0 && time.Duration(c.at-last.at) < beaconBurst {
			if c.name != last.name && !counted {
				together++
				counted = true
			}
			last = c
			continue
		}
		beats, last, counted = append(beats, c.at), c, false
	}
	if len(beats) < 2 {
		return beats, together
	}
	usual := fitSchedule(beats).usual
	for i := len(beats) - 1; i > 0; i-- {
		if time.Duration(beats[i]-beats[i-1]) > beaconSleep*usual {
			return beats[i:], together
		}
	}
	return beats, together
}

// anyRegular reports whether one of the names keeps a schedule by itself.
func (d *Beacon) anyRegular(client string, names []rotatingName) bool {
	return slices.ContainsFunc(names, func(n rotatingName) bool {
		log, ok := d.contacts.peek(pairKey(client, n.name))
		return ok && log.regularSince != 0
	})
}

// allNew reports whether every name first appeared after the detector had settled.
func (d *Beacon) allNew(names []rotatingName) bool {
	return !slices.ContainsFunc(names, func(n rotatingName) bool {
		use, ok := d.names.peek(n.name)
		return !ok || time.Duration(use.first-d.watching) < beaconSettle
	})
}

func quoteNames(names []rotatingName) []string {
	out := make([]string, 0, exampleLabels)
	for _, n := range names[:min(len(names), exampleLabels)] {
		out = append(out, strings.Clone(n.name))
	}
	return out
}
