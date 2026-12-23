package detection

// New destinations: a client that keeps asking for a domain nobody on the network used before.
//
// New alone says little. People open new sites every day, and so does software. What is counted
// is the hours in which one client asked for the new domain, and only for a client whose past
// says something about it:
//
//   - Hours in which the client is normally idle and asks for none of its usual domains. A
//     program that calls out while nobody is at the machine shows up there. A person who works
//     late or travels does not, because they use the usual sites as well.
//   - All hours, when the client runs around the clock and hardly ever takes up new domains: a
//     server, an appliance.
//
// Popularity overrides both. A domain more than a few clients ask for is not unusual because
// they started this week, and one that anybody asked for before is not new.
//
// Many new domains in a short time are a second question, asked of the client as a whole; see
// destination_burst.go. New domains that begin together raise one finding; see
// destination_group.go.
//
// The detector learns first and is silent meanwhile. What it learned is stored with the read
// position (see destination_past.go), because learning takes longer than the replay after a restart
// reaches back. Its findings are of low severity. Its other use is to support the findings of
// other detectors about the same client and domain; see Enrich.

import (
	"errors"
	"math/bits"
	"slices"
	"time"
)

const (
	destinationName    = "destination.new_for_client"
	destinationVersion = "4"

	// destinationWindow is the time over which hours are counted.
	destinationWindow = 24 * time.Hour
	// destinationNew is how long after its first lookup a domain counts as new.
	destinationNew = 7 * 24 * time.Hour
	// destinationUsers is how many clients may ask for a domain before it is popular.
	destinationUsers = 2
	// destinationDays is how many of a client's earlier days must be known to judge it.
	destinationDays = 4
	// destinationSteady is how many new domains a client may have brought in, in the two weeks
	// before, and still count as one that hardly ever does.
	destinationSteady = 2
	// destinationPause is the daily pause, in hours, that shows a client is not a machine that
	// runs by itself: a person sleeps, a shop closes.
	destinationPause = 6
	// destinationIdleShare makes an hour of the day idle: the client was active in it on at
	// most one of this many days.
	destinationIdleShare = 10
)

// DestinationConfig is the detector's enable switch and thresholds.
type DestinationConfig struct {
	Enabled bool
	// Learning is how long the detector watches a deployment, and each client, before it says
	// what is new. A week shows it every day of the week once.
	Learning time.Duration
	// MinHours is in how many separate hours of one day the client must ask for the domain.
	MinHours int
	// MinPeriods is in how many separate five-minute periods of two hours a client must bring
	// in domains nobody used before, for all of them together to raise.
	MinPeriods int
}

// DefaultDestinationConfig is the shipped threshold set. Four separate hours are more than most
// people spend on a site they just found. Eight periods are forty minutes with something new in each.
func DefaultDestinationConfig() DestinationConfig {
	return DestinationConfig{Enabled: true, Learning: 7 * 24 * time.Hour, MinHours: 4, MinPeriods: 8}
}

// Validate rejects a learning time that shows no daily rhythm or is longer than the detector
// remembers, and a number of hours that one visit or no client could reach.
func (c DestinationConfig) Validate() error {
	switch {
	case c.Learning < destinationDays*day || c.Learning > 14*day:
		return errors.New("detection: the destination learning time must be between 96h and 336h")
	case c.MinHours < 2 || c.MinHours > 24:
		return errors.New("detection: destination hours must be between 2 and 24")
	case c.MinPeriods < 3 || c.MinPeriods > maskBits:
		return errors.New("detection: destination periods must be between 3 and 24")
	}
	return nil
}

// Destination is the detector. Build it with NewDestination.
type Destination struct {
	cfg DestinationConfig

	clients *Bounded[clientPast] // by client
	once    *Bounded[domainPast] // by domain: asked for on one day only
	kept    *Bounded[domainPast] // by domain: asked for on two days or more
	uses    *Bounded[newUse]     // by client and new domain
	recent  *Bounded[lastHours]  // by client
	crowded int64                // new domains dropped from a client's full list

	clock   learnClock
	unsaved map[string]bool // memory keys changed since the last commit
}

// newUse is the hours in which one client asked for one new domain.
type newUse struct {
	first, last int64 // Unix seconds
	asked, idle recentMask
}

// NewDestination builds the detector. Its maps come from the runtime's factory.
func NewDestination(state StateFactory, cfg DestinationConfig) *Destination {
	d := &Destination{
		cfg:     cfg,
		clients: state.Clients[clientPast]("clients"),
		once:    state.Domains[domainPast]("domains_seen_once"),
		kept:    state.Domains[domainPast]("domains"),
		uses:    state.Domains[newUse]("new_domains"),
		recent:  state.Clients[lastHours]("client_periods"),
		unsaved: map[string]bool{},
	}
	d.clients.onEvict = func(key string, _ clientPast) { d.unsaved[clientKey+key] = true }
	d.once.onEvict = func(key string, _ domainPast) { d.unsaved[domainKey+key] = true }
	d.kept.onEvict = func(key string, p domainPast) {
		d.unsaved[domainKey+key] = true
		if d.clock.Last-int64(p.LastDay)*daySeconds < int64(d.cfg.Learning/time.Second) {
			// A domain in use was forgotten. It would look new when it returns, so what is
			// new cannot be said until the set has held for a learning time again.
			d.clock.Began = d.clock.Last
		}
	}
	return d
}

// Describe names the detector. The window is what the replay after a restart must cover; what
// takes longer to learn is stored.
func (d *Destination) Describe() Descriptor {
	return Descriptor{Name: destinationName, Version: destinationVersion, Window: destinationWindow}
}

// Structures reports the bounded state.
func (d *Destination) Structures() []Structure {
	recent := d.recent.report()
	recent.Drops += d.crowded
	return []Structure{d.clients.report(), d.once.report(), d.kept.report(), d.uses.report(), recent}
}

// Learning reports whether the detector is still learning what is usual.
func (d *Destination) Learning() bool { return !d.learned(d.clock.Last) }

// learned reports whether the learning time was over at a moment.
func (d *Destination) learned(at int64) bool {
	return d.clock.Began != 0 && at >= d.clock.Began+int64(d.cfg.Learning/time.Second)
}

// Observe records who asked for what and raises the clients that keep to a new domain.
func (d *Destination) Observe(batch []Record, _ time.Time) []Candidate {
	var out []Candidate
	raised := map[string]int{}
	add := func(c Candidate) {
		key := c.ClientID + "\x00" + c.Domain
		if i, again := raised[key]; again {
			out[i] = c
			return
		}
		raised[key] = len(out)
		out = append(out, c)
	}
	for _, r := range batch {
		if r.ClientID == "" || r.Action != actionAllow || r.Rcode != rcodeSuccess {
			continue
		}
		_, domain, ok := registeredName(r.Name)
		if !ok {
			continue
		}
		d.lookup(r, domain, add)
	}
	return out
}

// lookup records one answered lookup and raises what the client's lookups add up to: a finding
// about this domain, or one about the client, without a domain, for many new ones.
func (d *Destination) lookup(r Record, domain string, raise func(Candidate)) {
	at := r.At.Unix()
	d.tick(at)
	id := stableHash(r.ClientID)
	client := d.client(id, at)
	past, created := d.domain(stableHash(domain), at)
	recent := d.recent.Entry(id, func() lastHours { return lastHours{} })
	if past.First == at {
		recent.arrived(domain, at)
	}
	if created {
		client.brought(at)
		d.unsaved[clientKey+id] = true
		if c, ok := d.burst(r, recent, client); ok {
			raise(c)
		}
	}
	if past.addUser(id) {
		d.unsaved[domainKey+stableHash(domain)] = true
	}
	if !d.isNew(past, at) {
		client.Usual.mark(at / hourSeconds)
		recent.usual.mark(at / periodSeconds)
		return
	}
	hash := stableHash(domain)
	use := d.uses.Entry(id+hash, func() newUse { return newUse{first: at, last: at} })
	before := use.last
	use.first, use.last = min(use.first, at), max(use.last, at)
	use.asked.mark(at / hourSeconds)
	if client.idleAt(hourOfDay(at), past.First) {
		use.idle.mark(at / hourSeconds)
	}
	d.begin(recent, started{arrival{domain, past.First}, hash, at})
	if c, ok := d.judge(r, domain, *client, *past, *use); ok && d.speaks(asker{id, client, recent}, hash, at, before) {
		c.Evidence = append(c.Evidence, d.group(id, hash, at)...)
		raise(c)
	}
}

// knows reports whether a client's past before a moment is long enough to judge it.
func (d *Destination) knows(c *clientPast, at int64) bool {
	return at-c.First >= int64(d.cfg.Learning/time.Second) && c.daysBefore(at) >= destinationDays
}

// isNew reports whether nobody asked for a domain while the detector learned, and few do now.
func (d *Destination) isNew(p *domainPast, at int64) bool {
	return d.learned(p.First) && at-p.First < int64(destinationNew/time.Second) && p.Count <= destinationUsers
}

// hoursOf is what the hours of one new domain say about a client.
type hoursOf struct {
	asked, idle int
	steady      bool
}

func (d *Destination) hours(client *clientPast, past *domainPast, use *newUse) hoursOf {
	if !d.knows(client, past.First) {
		return hoursOf{}
	}
	last := use.last / hourSeconds
	return hoursOf{
		asked:  bits.OnesCount32(use.asked.until(last)),
		idle:   bits.OnesCount32(use.idle.until(last) &^ client.Usual.until(last)),
		steady: client.steady(past.First),
	}
}

// reach reports whether the hours that count are at least n.
func (h hoursOf) reach(n int) bool { return h.asked >= n && (h.idle >= n || h.steady) }

// judge decides whether the hours of one new domain are out of the ordinary for this client.
func (d *Destination) judge(r Record, domain string, client clientPast, past domainPast, use newUse) (Candidate, bool) {
	h := d.hours(&client, &past, &use)
	if !h.reach(d.cfg.MinHours) {
		return Candidate{}, false
	}
	c := Candidate{
		ClientID: r.ClientID, ClientTag: r.ClientTag, Domain: domain,
		WindowSeconds: int(destinationWindow / time.Second),
		FirstSeen:     time.Unix(use.first, 0).UTC(), LastSeen: r.At,
		Severity: "low", Confidence: "low",
		Evidence: []Evidence{
			{Metric: "distinct_hours", Value: float64(h.asked), Threshold: float64(d.cfg.MinHours), Comparator: ">="},
			d.age(&past, use.last),
			{Metric: "clients", Value: float64(past.Count), Threshold: destinationUsers, Comparator: "<="},
		},
	}
	if h.idle >= d.cfg.MinHours {
		c.Evidence = append(c.Evidence, Evidence{Metric: "usually_idle_hours", Value: float64(h.idle), Threshold: float64(d.cfg.MinHours), Comparator: ">="})
	}
	if h.steady {
		c.Evidence = append(c.Evidence, client.before(past.First))
	}
	return c, true
}

// age is the evidence that a domain is new to the whole deployment.
func (d *Destination) age(p *domainPast, at int64) Evidence {
	return Evidence{Metric: "domain_age_hours", Value: float64((at - p.First) / hourSeconds), Threshold: destinationNew.Hours(), Comparator: "<"}
}

// Enrich raises the confidence of findings that support each other: another detector's about a
// client and a domain that is new to the deployment, and this detector's when another one named
// the same client and domain in the pass, or a domain that began together with it. It changes no
// severity.
func (d *Destination) Enrich(raised []Candidate) {
	type subject struct{ client, hash string }
	agreeing := map[subject][]string{} // the other detectors, by what they named
	for i := range raised {
		c := &raised[i]
		_, domain, ok := registeredName(c.Domain)
		if !ok || c.Detector == destinationName {
			continue
		}
		on := subject{c.ClientID, stableHash(domain)}
		agreeing[on] = append(agreeing[on], c.Detector)
		past, known := d.known(stableHash(domain))
		if known && d.isNew(&past, d.clock.Last) && slices.Contains(past.Users[:], stableHash64(c.ClientID)) {
			c.support(d.age(&past, d.clock.Last))
		}
	}
	for i := range raised {
		c := &raised[i]
		if c.Detector != destinationName || c.Domain == "" {
			continue
		}
		hash, by := stableHash(c.Domain), map[string]bool{}
		_, others := d.together(stableHash(c.ClientID), hash, c.LastSeen.Unix())
		for _, h := range append(others, hash) {
			for _, name := range agreeing[subject{c.ClientID, h}] {
				by[name] = true
			}
		}
		if len(by) > 0 {
			c.support(Evidence{Metric: "agreeing_detectors", Value: float64(len(by)), Threshold: 1, Comparator: ">="})
		}
	}
}

// support adds evidence from another detector and raises the confidence one band.
func (c *Candidate) support(e Evidence) {
	c.Evidence = append(c.Evidence, e)
	if c.Confidence == "low" {
		c.Confidence = "medium"
		return
	}
	c.Confidence = "high"
}
