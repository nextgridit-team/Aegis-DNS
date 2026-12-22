package detection

// Subdomain breadth: one client asking for many different host names under one parent.
//
// Walking a list of likely names (vpn, mail, staging, git) finds the services of a network
// before attacking them. Each lookup is an ordinary word and may well resolve, so neither the
// text of the names nor their answers give it away. What does is one client meeting many names
// under one parent that nobody else asks for and that it does not come back to.
//
// A name therefore stops counting when another client asks for it too, or when the client
// returns to it twice, which is how hosts in use behave. The client is also compared with the
// broadest other client under the same parent: on a platform where everyone meets many names,
// many names say nothing.
//
// Some names never count: service-discovery labels, numbers (web1 and web2 are one name),
// internationalized names, labels too long to be a host's role, and private suffixes. Sets
// that read as generated text belong to the subdomain entropy detector.
//
// Severity is low, or medium when at least half of the names do not exist, which guessing
// explains and using does not. It is never high: a tool that sweeps an operator's own hosts
// looks the same.

import (
	"errors"
	"hash/maphash"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	breadthName    = "breadth.parent_labels"
	breadthVersion = "1"

	// breadthHistory is how many times MinLabels of names are kept per client and parent.
	breadthHistory = 4
	// breadthNorm is how many times broader than any other client this one must be.
	breadthNorm = 2
	// breadthFailedPercent is the share of missing names that makes the severity medium.
	breadthFailedPercent = 50
	// breadthReturns is how many separate returns make a name a host in use. One is not
	// enough, or walking a list twice would hide it.
	breadthReturns = 2
	// broadClients is how many clients' breadth is remembered per parent.
	broadClients = 4
	// longestHostLabel is the most letters a label may have and still read as a host's name
	// rather than a title.
	longestHostLabel = 20
)

// BreadthConfig is the detector's enable switch and thresholds.
type BreadthConfig struct {
	Enabled bool
	// Window is how far back names count.
	Window time.Duration
	// MinLabels is how many distinct names under one parent raise a finding.
	MinLabels int
}

// DefaultBreadthConfig is the shipped threshold set.
func DefaultBreadthConfig() BreadthConfig {
	return BreadthConfig{Enabled: true, Window: 4 * time.Hour, MinLabels: 20}
}

// Validate rejects thresholds the detector cannot keep bounded, or that ordinary use of a
// handful of hosts would cross.
func (c BreadthConfig) Validate() error {
	switch {
	case c.Window < time.Minute:
		return errors.New("detection: breadth window must be at least 1m")
	case c.MinLabels < 5 || c.MinLabels > maxLabelThreshold:
		return errors.New("detection: breadth labels must be between 5 and 256")
	}
	return nil
}

// Breadth is the detector. Build it with NewBreadth.
type Breadth struct {
	cfg     BreadthConfig
	seed    maphash.Seed
	pairs   *Bounded[hostSet]    // by client and parent
	parents *Bounded[parentNorm] // by parent, across clients
	drops   int64                // counting names a full set overwrote
}

// hostSet is the recent names one client asked for under one parent, oldest overwritten.
type hostSet struct {
	hosts    []seenHost
	next     int
	examples []string
}

// seenHost is one name. The text is not kept, only a hash of it.
type seenHost struct {
	hash        uint64
	first, last int64 // Unix nanoseconds
	bits        float32
	returns     uint8
	missing     bool
	shared      bool
}

// parentNorm is what the deployment asks for under one parent.
type parentNorm struct {
	names domainHistory
	broad []clientBreadth
}

type clientBreadth struct {
	client string
	hosts  int
	last   int64
}

// NewBreadth builds the detector with its state bounded by the factory's domain cap. The
// configuration must have passed Validate.
func NewBreadth(f StateFactory, cfg BreadthConfig) *Breadth {
	return &Breadth{
		cfg:     cfg,
		seed:    maphash.MakeSeed(),
		pairs:   f.Domains[hostSet]("client_parent_hosts"),
		parents: f.Domains[parentNorm]("parent_hosts"),
	}
}

// Describe names the detector and its window.
func (d *Breadth) Describe() Descriptor {
	return Descriptor{Name: breadthName, Version: breadthVersion, Window: d.cfg.Window}
}

// Structures reports both bounded maps. Drops counts names overwritten in a full set while they
// still counted: the measured total is then a floor.
func (d *Breadth) Structures() []Structure {
	pairs := d.pairs.report()
	pairs.Drops = d.drops
	return []Structure{pairs, d.parents.report()}
}

// Observe counts this batch's host names and returns at most one candidate per client and
// parent, measured at the last name that crossed.
func (d *Breadth) Observe(batch []Record, _ time.Time) []Candidate {
	var out []Candidate
	raised := map[string]int{}
	for _, r := range batch {
		if r.ClientID == "" || r.Action != actionAllow {
			continue
		}
		label, parent, ok := splitHost(r.Name)
		if !ok {
			continue
		}
		stem := hostStem(label)
		if stem == "" {
			continue
		}
		cand, crossed := d.host(r, label, stem, parent)
		if !crossed {
			continue
		}
		key := pairKey(r.ClientID, parent)
		if i, seen := raised[key]; seen {
			out[i] = cand
			continue
		}
		raised[key] = len(out)
		out = append(out, cand)
	}
	return out
}

// splitHost separates a name into its first label and the parent, which must be a registrable
// domain or lie below one.
func splitHost(name string) (label, parent string, ok bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	label, parent, ok = strings.Cut(name, ".")
	if !ok || slices.Contains(privateSuffixes, name[strings.LastIndexByte(name, '.')+1:]) {
		return "", "", false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(parent)
	return label, parent, err == nil
}

// hostStem is a label without its numbers, or empty when the label cannot be a host's role.
func hostStem(label string) string {
	if strings.HasPrefix(label, "_") || strings.HasPrefix(label, idnPrefix) {
		return ""
	}
	stem := strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' {
			return -1
		}
		return c
	}, label)
	stem = strings.Trim(stem, "-")
	if len(stem) < 2 || len(stem) > longestHostLabel {
		return ""
	}
	return stem
}

// host records one name and measures the pair.
func (d *Breadth) host(r Record, label, stem, parent string) (Candidate, bool) {
	hash, at := maphash.String(d.seed, stem), r.At.UnixNano()
	norm := d.parents.Entry(parent, func() parentNorm { return parentNorm{} })
	shared := d.sharedHost(norm, r.ClientID, parent, hash)
	set := d.pairs.Entry(pairKey(r.ClientID, parent), func() hostSet { return hostSet{} })
	if known := set.find(hash); known != nil {
		known.seen(r, shared)
		return d.measure(r, parent, norm, set)
	}
	host := seenHost{
		hash: hash, first: at, last: at, shared: shared,
		bits: float32(scoreSubdomain(label).bits), missing: r.Rcode == rcodeNXDomain,
	}
	if len(set.hosts) < breadthHistory*d.cfg.MinLabels {
		set.hosts = append(set.hosts, host)
	} else {
		if d.counts(r.At, set.hosts[set.next]) {
			d.drops++
		}
		set.hosts[set.next] = host
		set.next = (set.next + 1) % len(set.hosts)
	}
	if !shared {
		set.examples = keepExample(set.examples, label)
	}
	return d.measure(r, parent, norm, set)
}

func (s *hostSet) find(hash uint64) *seenHost {
	for i := range s.hosts {
		if s.hosts[i].hash == hash {
			return &s.hosts[i]
		}
	}
	return nil
}

// seen notes another lookup of a known name. Lookups close together, such as an address pair
// or a retry, are one visit.
func (h *seenHost) seen(r Record, shared bool) {
	if since(r.At, h.last) >= reuseAfter && h.returns < breadthReturns {
		h.returns++
	}
	h.last = max(h.last, r.At.UnixNano())
	h.missing = h.missing && r.Rcode == rcodeNXDomain
	h.shared = h.shared || shared
}

// counts reports whether a name still says something about the client.
func (d *Breadth) counts(at time.Time, h seenHost) bool {
	return !h.shared && h.returns < breadthReturns && since(at, h.last) <= d.cfg.Window
}

// sharedHost reports whether another client already asked for this name, and if so stops it
// counting for that client too.
func (d *Breadth) sharedHost(norm *parentNorm, client, parent string, hash uint64) bool {
	other, known := norm.names.asker(hash)
	if !known {
		norm.names.add(firstAsker{hash: hash, client: client})
		return false
	}
	if other == client {
		return false
	}
	if set := d.pairs.At(pairKey(other, parent)); set != nil {
		if h := set.find(hash); h != nil {
			h.shared = true
		}
	}
	return true
}

// broadest notes this client's breadth and returns that of the broadest other client inside the
// window. Only the broadest clients are remembered.
func (n *parentNorm) broadest(client string, hosts int, at int64, window time.Duration) int {
	n.broad = slices.DeleteFunc(n.broad, func(b clientBreadth) bool {
		return b.client == client || time.Duration(at-b.last) > window
	})
	other, narrowest := 0, 0
	for i, b := range n.broad {
		other = max(other, b.hosts)
		if b.hosts < n.broad[narrowest].hosts {
			narrowest = i
		}
	}
	mine := clientBreadth{client: client, hosts: hosts, last: at}
	switch {
	case len(n.broad) < broadClients:
		n.broad = append(n.broad, mine)
	case hosts > n.broad[narrowest].hosts:
		n.broad[narrowest] = mine
	}
	return other
}

// measure totals the names that still count and compares them with the threshold and with the
// other clients.
func (d *Breadth) measure(r Record, parent string, norm *parentNorm, set *hostSet) (Candidate, bool) {
	hosts, missing, bits, first := 0, 0, 0.0, r.At.UnixNano()
	for _, h := range set.hosts {
		if !d.counts(r.At, h) {
			continue
		}
		hosts++
		bits += float64(h.bits)
		first = min(first, h.first)
		if h.missing {
			missing++
		}
	}
	other := norm.broadest(r.ClientID, hosts, r.At.UnixNano(), d.cfg.Window)
	if hosts < d.cfg.MinLabels || hosts < breadthNorm*other || bits > 0 {
		return Candidate{}, false
	}
	percent := 100 * float64(missing) / float64(hosts)
	c := Candidate{
		ClientID:      r.ClientID,
		ClientTag:     r.ClientTag,
		Domain:        strings.Clone(parent),
		WindowSeconds: int(d.cfg.Window / time.Second),
		FirstSeen:     time.Unix(0, first).UTC(),
		LastSeen:      r.At,
		Severity:      "low",
		Confidence:    "low",
		Evidence: []Evidence{
			{Metric: "distinct_hosts", Value: float64(hosts), Threshold: float64(d.cfg.MinLabels), Comparator: ">=", Examples: slices.Clone(set.examples)},
			{Metric: "times_broadest_other_client", Value: float64(hosts) / float64(max(other, 1)), Threshold: breadthNorm, Comparator: ">="},
			{Metric: "mean_generated_text_bits", Value: bits / float64(hosts), Threshold: 0, Comparator: "<="},
			{Metric: "missing_hosts", Value: float64(missing), Threshold: 0, Comparator: ">="},
		},
	}
	if percent >= breadthFailedPercent {
		c.Severity, c.Confidence = "medium", "medium"
		c.Evidence = append(c.Evidence, Evidence{Metric: "missing_percent", Value: percent, Threshold: breadthFailedPercent, Comparator: ">="})
	}
	return c, true
}
