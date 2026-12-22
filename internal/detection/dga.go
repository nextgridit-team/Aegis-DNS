package detection

// DGA-like names: one client asking for many registered names that do not exist.
//
// Malware that generates its control domains tries many names a day and its operator
// registers one or two, so the client collects NXDOMAIN answers for names nobody owns. Two
// shapes of that are recognised, because the names alone only give one of them away:
//
//   - Unlikely names. The failed names read as generated text (see labelscore.go). Few are
//     needed, since dead links and typing errors are made of words.
//   - Failing run. The names may be ordinary words, but there are many of them and most of
//     what the client asks for fails. This is weaker evidence and stays at low severity.
//
// What is counted is the registrable domain, once, however many names under it fail: an
// appended search suffix or a dead service is one domain. Not counted are answers local policy
// made up, domains that resolve for anyone in the deployment inside the window, and suffixes
// nobody can register under. The finding is about the client, so its domain is empty.

import (
	"errors"
	"hash/maphash"
	"math"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	dgaName    = "dga.nxdomain_run"
	dgaVersion = "1"

	actionAllow   = "allow"
	rcodeSuccess  = 0
	rcodeNXDomain = 3

	// dgaHighBand is how many times MinNames of unlikely names, with a failing run beside
	// them, make the severity high.
	dgaHighBand = 4
	// dgaHistory is how many times MinFailed the per-client histories hold.
	dgaHistory = 4
	// maxFailedThreshold bounds MinFailed, and with it the per-client histories.
	maxFailedThreshold = 256
)

// privateSuffixes are top-level names reserved for, or commonly used as, private naming.
// Hosts under them are not registered anywhere, so a missing one says nothing. arpa holds
// reverse lookups, where a missing name is the ordinary answer.
var privateSuffixes = []string{"arpa", "corp", "home", "internal", "intranet", "lan", "local", "localdomain", "localhost", "private"}

// DGAConfig is the detector's enable switch and thresholds.
type DGAConfig struct {
	Enabled bool
	// Window is how far back names count.
	Window time.Duration
	// MinNames is how many distinct unlikely names that do not exist raise a finding.
	MinNames int
	// MinBits is how many bits of evidence for generated text make a name unlikely. It is
	// lower than for subdomains: a registered name is short, and it has already failed.
	MinBits int
	// MinFailed is how many distinct names of any kind that do not exist raise a finding
	// when they are also most of what the client asks for.
	MinFailed int
	// MinFailedPercent is that share of the client's distinct domains.
	MinFailedPercent int
}

// DefaultDGAConfig is the shipped threshold set.
func DefaultDGAConfig() DGAConfig {
	return DGAConfig{
		Enabled:          true,
		Window:           2 * time.Hour,
		MinNames:         12,
		MinBits:          3,
		MinFailed:        40,
		MinFailedPercent: 60,
	}
}

// Validate rejects thresholds the detector cannot keep bounded, or that would fire on
// every client.
func (c DGAConfig) Validate() error {
	switch {
	case c.Window < time.Minute:
		return errors.New("detection: dga window must be at least 1m")
	case c.MinFailed < 2 || c.MinFailed > maxFailedThreshold:
		return errors.New("detection: dga failed names must be between 2 and 256")
	case c.MinNames < 2 || c.MinNames > dgaHistory*c.MinFailed:
		return errors.New("detection: dga names must be at least 2 and at most four times the failed names")
	case c.MinBits < 1:
		return errors.New("detection: dga bits must be at least 1")
	case c.MinFailedPercent < 1 || c.MinFailedPercent > 100:
		return errors.New("detection: dga failed percent must be between 1 and 100")
	}
	return nil
}

// DGA is the detector. Build it with NewDGA.
type DGA struct {
	cfg      DGAConfig
	seed     maphash.Seed
	clients  *Bounded[nameHistory] // by client
	resolved *Bounded[int64]       // by registrable domain: when it last resolved for anyone
	drops    int64                 // counting names a full history overwrote
}

// nameHistory is the distinct registrable domains one client recently asked for, split by
// whether they exist. Each list holds at most dgaHistory times MinFailed, oldest overwritten.
type nameHistory struct {
	failed     []failedName
	nextFailed int
	exists     []existingName
	nextExists int
}

type failedName struct {
	domain      string
	first, last int64 // Unix nanoseconds
	bits        float32
}

type existingName struct {
	hash uint64
	last int64 // Unix nanoseconds
}

// NewDGA builds the detector with its state bounded by the factory's caps. The configuration
// must have passed Validate.
func NewDGA(f StateFactory, cfg DGAConfig) *DGA {
	return &DGA{
		cfg:      cfg,
		seed:     maphash.MakeSeed(),
		clients:  f.Clients[nameHistory]("client_names"),
		resolved: f.Domains[int64]("resolved_domains"),
	}
}

// Describe names the detector and its window.
func (d *DGA) Describe() Descriptor {
	return Descriptor{Name: dgaName, Version: dgaVersion, Window: d.cfg.Window}
}

// Structures reports both bounded maps. Drops counts failed names overwritten in a full
// history while they still counted: the measured total is then a floor.
func (d *DGA) Structures() []Structure {
	clients := d.clients.report()
	clients.Drops = d.drops
	return []Structure{clients, d.resolved.report()}
}

// Observe counts this batch's failed names and returns at most one candidate per client,
// measured at the last failure that crossed.
func (d *DGA) Observe(batch []Record, _ time.Time) []Candidate {
	var out []Candidate
	raised := map[string]int{}
	for _, r := range batch {
		if r.Action != actionAllow || (r.Rcode != rcodeSuccess && r.Rcode != rcodeNXDomain) {
			continue
		}
		label, domain, ok := registeredName(r.Name)
		if !ok {
			continue
		}
		if r.Rcode == rcodeSuccess {
			d.exists(r, domain)
			continue
		}
		if r.ClientID == "" {
			continue
		}
		cand, crossed := d.failed(r, label, domain)
		if !crossed {
			continue
		}
		if i, seen := raised[r.ClientID]; seen {
			out[i] = cand
			continue
		}
		raised[r.ClientID] = len(out)
		out = append(out, cand)
	}
	return out
}

// registeredName returns the registrable domain of a name and the label its owner chose. It
// refuses names that nobody could have registered.
func registeredName(name string) (label, domain string, ok bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if slices.Contains(privateSuffixes, name[strings.LastIndexByte(name, '.')+1:]) {
		return "", "", false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return "", "", false
	}
	label, _, _ = strings.Cut(domain, ".")
	return label, domain, true
}

// exists records a domain that resolved, for the deployment and for the client that asked.
func (d *DGA) exists(r Record, domain string) {
	at := r.At.UnixNano()
	*d.resolved.Entry(domain, func() int64 { return at }) = at
	if r.ClientID == "" {
		return
	}
	h := d.history(r.ClientID)
	hash := maphash.String(d.seed, domain)
	for i := range h.exists {
		if h.exists[i].hash == hash {
			h.exists[i].last = at
			return
		}
	}
	entry := existingName{hash: hash, last: at}
	if len(h.exists) < dgaHistory*d.cfg.MinFailed {
		h.exists = append(h.exists, entry)
		return
	}
	h.exists[h.nextExists] = entry
	h.nextExists = (h.nextExists + 1) % len(h.exists)
}

func (d *DGA) history(client string) *nameHistory {
	return d.clients.Entry(client, func() nameHistory { return nameHistory{} })
}

// failed records a domain that does not exist and measures the client.
func (d *DGA) failed(r Record, label, domain string) (Candidate, bool) {
	h := d.history(r.ClientID)
	at := r.At.UnixNano()
	i := slices.IndexFunc(h.failed, func(n failedName) bool { return n.domain == domain })
	if i >= 0 {
		h.failed[i].last = at
		return d.measure(r, h)
	}
	name := failedName{domain: strings.Clone(domain), first: at, last: at, bits: float32(scoreSubdomain(label).bits)}
	if len(h.failed) < dgaHistory*d.cfg.MinFailed {
		h.failed = append(h.failed, name)
		return d.measure(r, h)
	}
	if since(r.At, h.failed[h.nextFailed].last) <= d.cfg.Window {
		d.drops++
	}
	h.failed[h.nextFailed] = name
	h.nextFailed = (h.nextFailed + 1) % len(h.failed)
	return d.measure(r, h)
}

// dgaMeasure is what one client's history adds up to inside the window.
type dgaMeasure struct {
	failed, unlikely, existing int
	unlikelyBits               float64
	first                      int64
}

func (m dgaMeasure) failedPercent() float64 {
	return 100 * float64(m.failed) / float64(m.failed+m.existing)
}

// measure totals the names that still count and compares them with the thresholds.
func (d *DGA) measure(r Record, h *nameHistory) (Candidate, bool) {
	if len(h.failed) < min(d.cfg.MinNames, d.cfg.MinFailed) {
		return Candidate{}, false
	}
	m := d.total(r, h)
	unlikely := m.unlikely >= d.cfg.MinNames
	run := m.failed >= d.cfg.MinFailed && m.failedPercent() >= float64(d.cfg.MinFailedPercent)
	if !unlikely && !run {
		return Candidate{}, false
	}
	c := Candidate{
		ClientID:      r.ClientID,
		ClientTag:     r.ClientTag,
		WindowSeconds: int(d.cfg.Window / time.Second),
		FirstSeen:     time.Unix(0, m.first).UTC(),
		LastSeen:      r.At,
		Severity:      "low",
		Confidence:    "low",
	}
	if unlikely {
		c.Severity, c.Confidence = "medium", "medium"
		c.Evidence = append(c.Evidence,
			Evidence{Metric: "unlikely_failed_names", Value: float64(m.unlikely), Threshold: float64(d.cfg.MinNames), Comparator: ">=", Examples: d.newestNames(r.At, h, d.cfg.MinBits)},
			Evidence{Metric: "mean_generated_text_bits", Value: m.unlikelyBits / float64(m.unlikely), Threshold: float64(d.cfg.MinBits), Comparator: ">="})
	}
	if run {
		c.Evidence = append(c.Evidence,
			Evidence{Metric: "failed_names", Value: float64(m.failed), Threshold: float64(d.cfg.MinFailed), Comparator: ">=", Examples: d.newestNames(r.At, h, math.MinInt)},
			Evidence{Metric: "failed_percent", Value: m.failedPercent(), Threshold: float64(d.cfg.MinFailedPercent), Comparator: ">="})
	}
	if run && m.unlikely >= dgaHighBand*d.cfg.MinNames {
		c.Severity, c.Confidence = "high", "high"
	}
	return c, true
}

// total walks one client's history. The walk is bounded by the history's size.
func (d *DGA) total(r Record, h *nameHistory) dgaMeasure {
	m := dgaMeasure{first: r.At.UnixNano()}
	for _, n := range h.failed {
		if !d.counts(r.At, n) {
			continue
		}
		m.failed++
		m.first = min(m.first, n.first)
		if n.bits >= float32(d.cfg.MinBits) {
			m.unlikely++
			m.unlikelyBits += float64(n.bits)
		}
	}
	for _, n := range h.exists {
		if since(r.At, n.last) <= d.cfg.Window {
			m.existing++
		}
	}
	return m
}

// counts reports whether a failed name is inside the window and has not resolved for anyone in
// the deployment since the window began.
func (d *DGA) counts(at time.Time, n failedName) bool {
	if since(at, n.last) > d.cfg.Window {
		return false
	}
	resolved, ok := d.resolved.peek(n.domain)
	return !ok || since(at, resolved) > d.cfg.Window
}

// newestNames quotes the names with at least minBits that were asked most recently, newest
// first.
func (d *DGA) newestNames(at time.Time, h *nameHistory, minBits int) []string {
	out := make([]string, 0, exampleLabels)
	taken := [exampleLabels]int{-1, -1, -1}
	for len(out) < exampleLabels {
		best := -1
		for i, n := range h.failed {
			if float64(n.bits) < float64(minBits) || slices.Contains(taken[:], i) {
				continue
			}
			if (best < 0 || n.last > h.failed[best].last) && d.counts(at, n) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		taken[len(out)] = best
		out = append(out, h.failed[best].domain)
	}
	return out
}
