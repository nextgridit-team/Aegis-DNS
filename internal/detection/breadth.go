package detection

// Subdomain breadth: one client asking for many different host names under one parent.
//
// Walking a list of likely names (vpn, mail, staging, git) finds the services of a network
// before attacking them. Each lookup is an ordinary word and may well resolve, so neither the
// text of the names nor their answers give it away. What does is one client meeting many names
// under one parent that nobody else asks for and that it does not come back to.
//
// A name therefore stops counting when another client asks for it too, or when the client
// returns to it twice, which is how hosts in use behave, or when the client met it in an earlier
// sweep that raised (see breadth_sweeps.go). The client is also compared with the
// broadest other client under the same parent: on a platform where everyone meets many names,
// many names say nothing.
//
// Some names never count: service-discovery labels, internationalized names, labels too long to
// be a host's role, and private suffixes. Sets that read as generated text belong to the subdomain
// entropy detector.
//
// Names that differ only in their number are one name, because a server farm has many and its
// clients meet them all. The numbers of a farm exist, though, and guessed ones often do not. When at
// least a quarter of the numbers of one name do not exist, each of those counts by itself and
// vouches for one that does.
//
// Severity is low, or medium when at least half of the names do not exist, which guessing
// explains and using does not. It is never high: a tool that sweeps an operator's own hosts
// looks the same.

import (
	"errors"
	"hash/maphash"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	breadthName    = "breadth.parent_labels"
	breadthVersion = "3"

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
	// hostNumbers is how high hosts are counted. A larger number is an identifier: nobody walks
	// those one by one.
	hostNumbers = 1000
	// guessedShare is how many numbers of one name there may be for each that does not exist,
	// before the name reads as a farm with some retired hosts.
	guessedShare = 4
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
	// absent is scratch space for tally: by family, the missing numbers of names that read as
	// guessed.
	absent map[uint64]int

	swept     *Bounded[sweptParent] // by client and parent: what an earlier sweep met
	forgotten int64                 // names a full sweptParent overwrote
	unsaved   map[string]bool       // memory keys changed since the last commit
	today     int32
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
	name        uint32 // a hash that is the same in every process
	first, last int64  // Unix nanoseconds
	bits        float32
	stemBits    float32 // the same without the number
	returns     uint8
	missing     bool
	shared      bool
	known       bool // met in an earlier sweep
	// family is set on a numbered name kept by itself because it did not exist: the hash of the
	// name without its number.
	family uint64
	// numbers is set on a name without its number: which of its numbers existed.
	numbers numberSet
}

// numberSet remembers numbers for between half a window and a whole one. Each has one bit, counted
// round after 64, so a large farm reads smaller than it is.
type numberSet struct {
	half        int64 // which half window now is
	now, before uint64
}

// at returns the set as it stands at a moment.
func (s numberSet) at(at time.Time, window time.Duration) numberSet {
	half := at.UnixNano() / int64(window/2)
	switch {
	case half == s.half+1:
		return numberSet{half: half, before: s.now}
	case half > s.half:
		return numberSet{half: half}
	}
	return s
}

func (s numberSet) count() int { return bits.OnesCount64(s.now | s.before) }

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
	d := &Breadth{
		cfg:     cfg,
		seed:    maphash.MakeSeed(),
		pairs:   f.Domains[hostSet]("client_parent_hosts"),
		parents: f.Domains[parentNorm]("parent_hosts"),
		absent:  map[uint64]int{},
		swept:   f.Clients[sweptParent]("swept_parents"),
		unsaved: map[string]bool{},
	}
	d.swept.onEvict = func(key string, _ sweptParent) { d.unsaved[sweptKey+key] = true }
	return d
}

// Describe names the detector and its window.
func (d *Breadth) Describe() Descriptor {
	return Descriptor{Name: breadthName, Version: breadthVersion, Window: d.cfg.Window}
}

// Structures reports the bounded maps. Drops counts names overwritten in a full set while they
// still counted: the measured total is then a floor.
func (d *Breadth) Structures() []Structure {
	pairs := d.pairs.report()
	pairs.Drops = d.drops
	swept := d.swept.report()
	swept.Drops = d.forgotten
	return []Structure{pairs, d.parents.report(), swept}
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
		d.forgetOld(r.At.Unix())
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

// hostNumber returns the number of a label that holds exactly one, below hostNumbers.
func hostNumber(label string) (n int, ok bool) {
	const digits = "0123456789"
	from, to := strings.IndexAny(label, digits), strings.LastIndexAny(label, digits)+1
	if from < 0 {
		return 0, false
	}
	n, err := strconv.Atoi(label[from:to])
	return n, err == nil && n < hostNumbers
}

// host records one name and measures the pair.
func (d *Breadth) host(r Record, label, stem, parent string) (Candidate, bool) {
	norm := d.parents.Entry(parent, func() parentNorm { return parentNorm{} })
	set := d.pairs.Entry(pairKey(r.ClientID, parent), func() hostSet { return hostSet{} })
	family, own := maphash.String(d.seed, stem), maphash.String(d.seed, label)
	n, numbered := hostNumber(label)
	bit := uint64(1) << (n % 64)
	switch {
	case !numbered:
		d.record(r, label, place{parent, norm, set}, seenHost{hash: family})
	case r.Rcode == rcodeNXDomain:
		// A number that existed before stays in the set of its name, because its bit may stand for
		// another number too. A host removed during a walk can so count twice.
		d.record(r, label, place{parent, norm, set}, seenHost{hash: own, family: family})
	default:
		if absent := set.find(own); absent != nil {
			absent.missing = false
		}
		whole := d.record(r, label, place{parent, norm, set}, seenHost{hash: family})
		whole.numbers = whole.numbers.at(r.At, d.cfg.Window)
		whole.numbers.now |= bit
	}
	return d.measure(r, parent, norm, set)
}

// place is where a lookup is recorded: the parent, and what is known below it.
type place struct {
	parent string
	norm   *parentNorm
	set    *hostSet
}

// record notes one lookup of a name, given by its hash and family, and returns its entry.
func (d *Breadth) record(r Record, label string, p place, host seenHost) *seenHost {
	set, shared := p.set, d.sharedHost(p.norm, r.ClientID, p.parent, host.hash)
	if known := set.find(host.hash); known != nil {
		if !d.fresh(r.At, *known) {
			known.known = d.metBefore(r, p.parent, known.name)
		}
		known.seen(r, shared)
		return known
	}
	host.first, host.last, host.shared = r.At.UnixNano(), r.At.UnixNano(), shared
	host.bits, host.stemBits = float32(scoreSubdomain(label).bits), float32(scoreSubdomain(hostStem(label)).bits)
	host.missing = r.Rcode == rcodeNXDomain
	if host.name = nameHash(label); host.family == 0 {
		host.name = nameHash(hostStem(label))
	}
	host.known = d.metBefore(r, p.parent, host.name)
	if !shared {
		set.examples = keepExample(set.examples, label)
	}
	if limit := breadthHistory * d.cfg.MinLabels; len(set.hosts) < limit {
		if len(set.hosts) == cap(set.hosts) {
			// Plain appending would double past the limit.
			set.hosts = append(make([]seenHost, 0, min(2*len(set.hosts)+1, limit)), set.hosts...)
		}
		set.hosts = append(set.hosts, host)
		return &set.hosts[len(set.hosts)-1]
	}
	at := set.next
	if d.counts(r.At, set.hosts[at]) {
		d.drops++
	}
	set.hosts[at] = host
	set.next = (at + 1) % len(set.hosts)
	return &set.hosts[at]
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
	return !h.shared && !h.known && h.returns < breadthReturns && d.fresh(at, h) && (h.family == 0 || h.missing)
}

func (d *Breadth) fresh(at time.Time, h seenHost) bool { return since(at, h.last) <= d.cfg.Window }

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

// hostTally adds up the names that still count.
type hostTally struct {
	hosts, missing, numbered int
	known                    int // names left out because an earlier sweep met them
	unvouched                int // existing numbers left out of hosts
	bits                     float64
	first                    int64
}

func (d *Breadth) tally(at time.Time, set *hostSet) hostTally {
	d.findGuessed(at, set)
	t := hostTally{first: at.UnixNano()}
	for _, h := range set.hosts {
		if h.known && d.fresh(at, h) {
			t.known++
		}
		n, numbered := d.weigh(at, h)
		if n == 0 {
			continue
		}
		t.hosts += n
		t.first = min(t.first, h.first)
		if h.missing {
			t.missing++
		}
		if numbered {
			t.numbered += n
			t.unvouched += max(h.numbers.at(at, d.cfg.Window).count()-n, 0)
			t.bits += float64(h.stemBits) * float64(n)
		} else {
			t.bits += float64(h.bits)
		}
	}
	return t
}

// findGuessed fills absent.
func (d *Breadth) findGuessed(at time.Time, set *hostSet) {
	clear(d.absent)
	for _, h := range set.hosts {
		if h.family != 0 && d.counts(at, h) {
			d.absent[h.family]++
		}
	}
	if len(d.absent) == 0 {
		return
	}
	for _, h := range set.hosts {
		absent := d.absent[h.hash]
		if absent > 0 && guessedShare*absent < absent+h.numbers.at(at, d.cfg.Window).count() {
			delete(d.absent, h.hash)
		}
	}
}

// weigh is how many names an entry stands for, and whether they are several numbers of one name.
// Only then is the number a counter and not part of a generated label.
func (d *Breadth) weigh(at time.Time, h seenHost) (n int, numbered bool) {
	if h.family != 0 {
		// The missing numbers of a farm are part of it, and the farm has an entry of its own.
		if d.absent[h.family] == 0 || !d.counts(at, h) {
			return 0, false
		}
		return 1, d.absent[h.family] > 1
	}
	// Asking for another number is not a return to the same host, so returns do not matter for
	// the numbers a guessed name vouches for.
	if n := min(h.numbers.at(at, d.cfg.Window).count(), d.absent[h.hash]); n > 0 && d.absent[h.hash] > 1 && !h.shared {
		return n, true
	}
	if d.counts(at, h) {
		return 1, false
	}
	return 0, false
}

// measure compares the names that still count with the threshold and with the other clients.
func (d *Breadth) measure(r Record, parent string, norm *parentNorm, set *hostSet) (Candidate, bool) {
	t := d.tally(r.At, set)
	hosts := t.hosts
	other := norm.broadest(r.ClientID, hosts, r.At.UnixNano(), d.cfg.Window)
	if hosts < d.cfg.MinLabels || hosts < breadthNorm*other || t.bits > 0 {
		return Candidate{}, false
	}
	d.firstSweep(r, parent, set)
	percent := 100 * float64(t.missing) / float64(hosts+t.unvouched)
	c := Candidate{
		ClientID:      r.ClientID,
		ClientTag:     r.ClientTag,
		Domain:        strings.Clone(parent),
		WindowSeconds: int(d.cfg.Window / time.Second),
		FirstSeen:     time.Unix(0, t.first).UTC(),
		LastSeen:      r.At,
		Severity:      "low",
		Confidence:    "low",
		Evidence: []Evidence{
			{Metric: "distinct_hosts", Value: float64(hosts), Threshold: float64(d.cfg.MinLabels), Comparator: ">=", Examples: slices.Clone(set.examples)},
			{Metric: "times_broadest_other_client", Value: float64(hosts) / float64(max(other, 1)), Threshold: breadthNorm, Comparator: ">="},
			{Metric: "mean_generated_text_bits", Value: t.bits / float64(hosts), Threshold: 0, Comparator: "<="},
			{Metric: "missing_hosts", Value: float64(t.missing), Threshold: 0, Comparator: ">="},
		},
	}
	if t.numbered > 0 {
		c.Evidence = append(c.Evidence, Evidence{Metric: "numbered_hosts", Value: float64(t.numbered), Threshold: 0, Comparator: ">"})
	}
	if t.known > 0 {
		c.Evidence = append(c.Evidence, Evidence{Metric: "hosts_of_earlier_sweeps", Value: float64(t.known), Threshold: 0, Comparator: ">"})
	}
	if percent >= breadthFailedPercent {
		c.Severity, c.Confidence = "medium", "medium"
		c.Evidence = append(c.Evidence, Evidence{Metric: "missing_percent", Value: percent, Threshold: breadthFailedPercent, Comparator: ">="})
	}
	return c, true
}
