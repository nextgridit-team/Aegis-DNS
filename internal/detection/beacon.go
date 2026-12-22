package detection

// Beaconing: one client asking for one name on a schedule.
//
// Malware that waits for orders calls home at an interval, exact or with a random share cut
// from it. Regular timing alone says little, because most regular lookups are ordinary
// software, so the timing test comes with three questions about the name:
//
//   - Who else asks? A name several clients use belongs to a product or the operating system
//     and does not raise. A name two clients use raises only when it is new to the deployment.
//   - Is it alone? When a client asks for two or more names of one registrable domain
//     regularly, that is a service or an open page being refreshed, and none of them raises.
//   - Who sets the interval? A busy client behind its own cache asks again each time the
//     record expires, so the record's lifetime becomes the interval. The query log does not
//     hold lifetimes, so an interval at or just above a usual one is marked in the evidence
//     and stays at low severity.
//
// Malware may also keep one schedule over several names; see beacon_rotation.go.
//
// Severity is medium only for a name that is new to the deployment, at an interval no usual
// record lifetime explains. It is never high: the only device of its make on a network, asking
// for its one cloud name, has the same timing as a beacon.

import (
	"errors"
	"hash/maphash"
	"slices"
	"strings"
	"time"
)

const (
	beaconName    = "beacon.fixed_interval"
	beaconVersion = "2"

	// beaconBurst joins the lookups of one contact: A and AAAA, retries, parallel sockets.
	beaconBurst = 5 * time.Second
	// beaconTolerance is how far an interval may be from the usual one, or from two or three
	// times it when a beat was missed, as a share of the usual one.
	beaconTolerance = 0.25
	// beaconMaxBeats is the longest gap, in usual intervals, still read as missed beats.
	beaconMaxBeats = 3
	// beaconSleep is the gap, in usual intervals, that starts the history again.
	beaconSleep = 4
	// beaconRegularFrom is how many intervals show that a name is regular at all, which
	// happens well before one can raise so that a service's names recognise each other.
	beaconRegularFrom = 10
	// beaconHistory is how many times MinSamples of intervals are kept per client and name.
	beaconHistory = 2
	// maxBeaconSamples bounds MinSamples, and with it the history.
	maxBeaconSamples = 128
	// beaconSettle is how long the detector must have been watching before a first sighting
	// makes a name new.
	beaconSettle = time.Hour
	// ordinarySharers is how many clients make a name ordinary; no more are remembered.
	ordinarySharers = 3
	// regularNames is how many regular names of one site are remembered per client.
	regularNames = 4
)

// usualLifetimes are the record lifetimes zones are commonly published with.
var usualLifetimes = []time.Duration{
	30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute,
	15 * time.Minute, 30 * time.Minute, time.Hour,
}

// BeaconConfig is the detector's enable switch and thresholds.
type BeaconConfig struct {
	Enabled bool
	// Window is how far back contacts count. The longest interval that can raise is Window
	// divided by MinSamples.
	Window time.Duration
	// MinSamples is how many intervals raise a finding.
	MinSamples int
	// MinDuration is how long the name must have been regular.
	MinDuration time.Duration
	// MinRegularPercent is the share of intervals that must fit the schedule.
	MinRegularPercent int
}

// DefaultBeaconConfig is the shipped threshold set.
func DefaultBeaconConfig() BeaconConfig {
	return BeaconConfig{
		Enabled:           true,
		Window:            24 * time.Hour,
		MinSamples:        20,
		MinDuration:       time.Hour,
		MinRegularPercent: 70,
	}
}

// Validate rejects thresholds the detector cannot keep bounded, that would fire on chance,
// or that no beacon could reach.
func (c BeaconConfig) Validate() error {
	switch {
	case c.Window < time.Minute:
		return errors.New("detection: beacon window must be at least 1m")
	case c.MinSamples < beaconRegularFrom || c.MinSamples > maxBeaconSamples:
		return errors.New("detection: beacon samples must be between 10 and 128")
	case c.MinDuration < time.Minute || c.MinDuration > c.Window:
		return errors.New("detection: beacon duration must be at least 1m and at most the window")
	case c.MinRegularPercent < 50 || c.MinRegularPercent > 100:
		return errors.New("detection: beacon regular percent must be between 50 and 100")
	}
	return nil
}

// Beacon is the detector. Build it with NewBeacon.
type Beacon struct {
	cfg      BeaconConfig
	seed     maphash.Seed
	watching int64                // the first record seen, in Unix nanoseconds
	contacts *Bounded[contactLog] // by client and name
	names    *Bounded[nameUse]    // by name, across clients
	sites    *Bounded[siteUse]    // by client and registrable domain
	own      *Bounded[ownLog]     // by client: contacts with names nobody else uses
}

// contactLog is one client's recent contacts with one name, oldest first. It holds one more
// time than beaconHistory times MinSamples.
type contactLog struct {
	times        []int64 // Unix nanoseconds
	heard        int64   // the last lookup, whether or not it began a contact
	usual        time.Duration
	regularSince int64 // zero while the name is not regular
}

// nameUse is when a name first appeared and which clients asked for it lately.
type nameUse struct {
	first   int64
	clients []sharer
}

type sharer struct {
	client string
	last   int64
}

// siteUse is the regular names one client asks for under one registrable domain.
type siteUse struct {
	regular []regularName
}

type regularName struct {
	hash uint64
	last int64
}

// NewBeacon builds the detector with its state bounded by the factory's domain cap. The
// configuration must have passed Validate.
func NewBeacon(f StateFactory, cfg BeaconConfig) *Beacon {
	return &Beacon{
		cfg:      cfg,
		seed:     maphash.MakeSeed(),
		contacts: f.Domains[contactLog]("client_name_contacts"),
		names:    f.Domains[nameUse]("names"),
		sites:    f.Domains[siteUse]("client_sites"),
		own:      f.Clients[ownLog]("client_own_names"),
	}
}

// Describe names the detector and its window.
func (d *Beacon) Describe() Descriptor {
	return Descriptor{Name: beaconName, Version: beaconVersion, Window: d.cfg.Window}
}

// Structures reports the four bounded maps.
func (d *Beacon) Structures() []Structure {
	return []Structure{d.contacts.report(), d.names.report(), d.sites.report(), d.own.report()}
}

// Observe adds this batch's contacts and returns at most one candidate per client and name, and
// one per client for a rotation, measured at the last contact that crossed. Refused queries are left out: policy already
// stopped them, and a client with nothing to cache retries on its own timer.
func (d *Beacon) Observe(batch []Record, _ time.Time) []Candidate {
	var out []Candidate
	raised := map[string]int{}
	keep := func(c Candidate) {
		key := pairKey(c.ClientID, c.Domain)
		if i, seen := raised[key]; seen {
			out[i] = c
			return
		}
		raised[key] = len(out)
		out = append(out, c)
	}
	for _, r := range batch {
		if d.watching == 0 {
			d.watching = r.At.UnixNano()
		}
		if r.ClientID == "" || r.Action != actionAllow {
			continue
		}
		_, domain, ok := registeredName(r.Name)
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(r.Name, "."))
		if cand, crossed := d.contact(r, name, domain); crossed {
			keep(cand)
		}
		if cand, crossed := d.rotation(r, name, domain); crossed {
			keep(cand)
		}
	}
	return out
}

// contact records one lookup and measures the pair.
func (d *Beacon) contact(r Record, name, domain string) (Candidate, bool) {
	at := r.At.UnixNano()
	use := d.names.Entry(name, func() nameUse { return nameUse{first: at} })
	use.asked(r.ClientID, at, d.cfg.Window)
	log := d.contacts.Entry(pairKey(r.ClientID, name), func() contactLog { return contactLog{} })
	log.add(at, d.cfg)
	beat, ok := log.measure(d.cfg)
	if !ok {
		return Candidate{}, false
	}
	site := d.sites.Entry(pairKey(r.ClientID, domain), func() siteUse { return siteUse{} })
	alone := site.markRegular(maphash.String(d.seed, name), at, d.cfg.Window)
	if !alone || beat.samples < d.cfg.MinSamples || beat.duration < d.cfg.MinDuration {
		return Candidate{}, false
	}
	isNew := time.Duration(use.first-d.watching) >= beaconSettle
	if len(use.clients) >= ordinarySharers || (len(use.clients) > 1 && !isNew) {
		return Candidate{}, false
	}
	return d.candidate(r, name, beat, isNew), true
}

// asked notes that a client used the name, forgetting clients outside the window.
func (u *nameUse) asked(client string, at int64, window time.Duration) {
	for i := range u.clients {
		if u.clients[i].client == client {
			u.clients[i].last = at
			return
		}
	}
	u.clients = slices.DeleteFunc(u.clients, func(s sharer) bool { return time.Duration(at-s.last) > window })
	if len(u.clients) < ordinarySharers {
		u.clients = append(u.clients, sharer{client: client, last: at})
	}
}

// markRegular notes a regular name and reports whether it is the only one of its site.
func (s *siteUse) markRegular(hash uint64, at int64, window time.Duration) bool {
	s.regular = slices.DeleteFunc(s.regular, func(n regularName) bool {
		return n.hash == hash || time.Duration(at-n.last) > window
	})
	alone := len(s.regular) == 0
	if len(s.regular) == regularNames {
		s.regular = slices.Delete(s.regular, 0, 1)
	}
	s.regular = append(s.regular, regularName{hash: hash, last: at})
	return alone
}

// add appends a contact. Lookups that follow each other closely are one contact however long
// they go on, because a steady stream has no schedule to find. A gap far beyond the
// usual interval means the client slept, so the history starts again.
func (l *contactLog) add(at int64, cfg BeaconConfig) {
	if n := len(l.times); n > 0 {
		quiet := time.Duration(at - l.heard)
		l.heard = max(l.heard, at)
		if quiet < beaconBurst {
			return
		}
		gap := time.Duration(at - l.times[n-1])
		if gap > cfg.Window || (l.usual > 0 && gap > beaconSleep*l.usual) {
			*l = contactLog{times: l.times[:0]}
		}
	}
	if len(l.times) > beaconHistory*cfg.MinSamples {
		l.times = slices.Delete(l.times, 0, 1)
	}
	l.times = append(l.times, at)
	l.heard = at
}

// beatMeasure is what a regular history adds up to.
type beatMeasure struct {
	samples        int
	usual          time.Duration
	regularPercent float64
	jitter         float64 // mean distance from the schedule, as a share of the interval
	since, last    int64
	duration       time.Duration
}

// measure compares the intervals with their median and reports whether they keep a schedule.
func (l *contactLog) measure(cfg BeaconConfig) (beatMeasure, bool) {
	n := len(l.times) - 1
	if n < beaconRegularFrom {
		return beatMeasure{}, false
	}
	fit := fitSchedule(l.times)
	l.usual = fit.usual
	if fit.percent < float64(cfg.MinRegularPercent) {
		l.regularSince = 0
		return beatMeasure{}, false
	}
	if l.regularSince == 0 {
		l.regularSince = l.times[0]
	}
	last := l.times[n]
	return beatMeasure{
		samples: n, usual: fit.usual, regularPercent: fit.percent, jitter: fit.jitter,
		since: l.regularSince, last: last, duration: time.Duration(last - l.regularSince),
	}, true
}

// scheduleFit is how closely contact times keep to their usual interval.
type scheduleFit struct {
	usual   time.Duration
	percent float64 // share of intervals within tolerance
	jitter  float64 // mean distance of those from the schedule, as a share of the interval
}

// fitSchedule compares the intervals between contacts, oldest first, with their median. It
// takes at least two and at most beaconHistory times maxBeaconSamples plus one of them.
func fitSchedule(times []int64) scheduleFit {
	var buffer [beaconHistory * maxBeaconSamples]time.Duration
	intervals := buffer[:len(times)-1]
	for i := range intervals {
		intervals[i] = time.Duration(times[i+1] - times[i])
	}
	slices.Sort(intervals)
	usual := intervals[len(intervals)/2]
	fits, distance := 0, 0.0
	for _, interval := range intervals {
		if off, ok := offSchedule(interval, usual); ok {
			fits++
			distance += off
		}
	}
	return scheduleFit{
		usual: usual, percent: 100 * float64(fits) / float64(len(intervals)), jitter: distance / float64(max(fits, 1)),
	}
}

// offSchedule returns how far an interval is from the nearest whole number of beats, as a
// share of one beat, and whether that is within tolerance.
func offSchedule(interval, usual time.Duration) (float64, bool) {
	ratio := float64(interval) / float64(usual)
	beats := min(max(float64(int(ratio+0.5)), 1), beaconMaxBeats)
	off := max(ratio-beats, beats-ratio)
	return off, off <= beaconTolerance
}

// usualLifetime returns the common record lifetime that would explain an interval: a cache
// asks again when the record has expired, never before, and a busy client soon after.
func usualLifetime(interval time.Duration) (time.Duration, bool) {
	for _, l := range usualLifetimes {
		if interval >= l*99/100 && interval <= l*110/100 {
			return l, true
		}
	}
	return 0, false
}

func (d *Beacon) candidate(r Record, name string, beat beatMeasure, isNew bool) Candidate {
	c := Candidate{
		ClientID:      r.ClientID,
		ClientTag:     r.ClientTag,
		Domain:        strings.Clone(name),
		WindowSeconds: int(d.cfg.Window / time.Second),
		FirstSeen:     time.Unix(0, beat.since).UTC(),
		LastSeen:      time.Unix(0, beat.last).UTC(),
		Severity:      "low",
		Confidence:    "medium",
		Evidence: []Evidence{
			{Metric: "interval_seconds", Value: beat.usual.Seconds(), Threshold: beaconBurst.Seconds(), Comparator: ">="},
			{Metric: "interval_jitter", Value: beat.jitter, Threshold: beaconTolerance, Comparator: "<="},
			{Metric: "regular_percent", Value: beat.regularPercent, Threshold: float64(d.cfg.MinRegularPercent), Comparator: ">="},
			{Metric: "interval_samples", Value: float64(beat.samples), Threshold: float64(d.cfg.MinSamples), Comparator: ">="},
			{Metric: "duration_seconds", Value: beat.duration.Seconds(), Threshold: d.cfg.MinDuration.Seconds(), Comparator: ">="},
		},
	}
	lifetime, explained := usualLifetime(beat.usual)
	switch {
	case explained:
		c.Confidence = "low"
		c.Evidence = append(c.Evidence, Evidence{
			Metric: "interval_near_usual_record_lifetime", Value: beat.usual.Seconds(), Threshold: lifetime.Seconds(), Comparator: ">="})
	case isNew:
		c.Severity = "medium"
	}
	return c
}
