package detection

// Subdomain entropy: one client asking for many generated-looking subdomains of one
// registrable domain.
//
// One random-looking label means nothing: content hosts, session identifiers and file hashes
// all have them. What ordinary software does not do is keep producing new ones. The detector
// counts, per client and registrable domain, the labels that score as generated text (see
// labelscore.go) and that nobody has used as a host name. A label stops counting when the
// same client comes back to it later, or when another client asks for it too: hashed content
// hosts are re-resolved and shared, while a payload is sent once by one machine.
//
// It raises when enough such labels, carrying enough characters, fall inside the window. The
// severity stays below high on purpose: label shape is evidence to combine, not a verdict.
//
// Two kinds of label have an ordinary explanation (see labelcontext.go) and count apart:
//
//   - Hash lookups: labels of one digest length that were mostly answered "no such name", with
//     some positive answers among them. That is a service being asked which hashes it lists. A
//     tunnel's server answers every query alike, and one that sends data back cannot do it in
//     negative answers.
//   - Workload names: a readable name with two short generated parts behind it.
//
// They do not raise until they fill the whole history, and then at low severity with the
// reason in the evidence. The labels without an explanation are judged by themselves first, so
// a payload among ordinary names raises as it would alone.

import (
	"errors"
	"hash/maphash"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	entropyName    = "entropy.subdomain_labels"
	entropyVersion = "2"

	// entropyMinRatio is the share of a random string's expected entropy a label must
	// reach. Random text of any length sits near 1.
	entropyMinRatio = 0.80
	// volumeBand is how many times the label threshold the higher bands need. It is also
	// what sizes the per-pair history, so the top band is a full history.
	volumeBand = 4
	// lookupNegativePercent is the share of negative answers from which digest-length labels
	// read as lookups, provided at least one answer was positive.
	lookupNegativePercent = 75
	// reuseAfter separates a retry, or an A and AAAA pair, from a client returning to a
	// host name it already resolved.
	reuseAfter = time.Minute
	// sharedHistory is how many recent labels per registrable domain are remembered to
	// notice a second client asking for one of them.
	sharedHistory = 128
	// exampleLabels is how many subdomains a finding quotes.
	exampleLabels = 3
	// maxLabelThreshold bounds MinLabels, and with it the per-pair history.
	maxLabelThreshold = 256
)

// SubdomainEntropyConfig is the detector's enable switch and thresholds.
type SubdomainEntropyConfig struct {
	Enabled bool
	// Window is how far back labels count.
	Window time.Duration
	// MinLabels is how many distinct generated-looking labels raise a finding.
	MinLabels int
	// MinCharacters is how many characters those labels carry together. Short host
	// hashes need many more labels to reach it than a payload does.
	MinCharacters int
	// MinBits is how many bits of evidence for generated text, over words, one subdomain
	// needs before it counts.
	MinBits int
}

// DefaultSubdomainEntropyConfig is the shipped threshold set.
func DefaultSubdomainEntropyConfig() SubdomainEntropyConfig {
	return SubdomainEntropyConfig{
		Enabled:       true,
		Window:        2 * time.Hour,
		MinLabels:     16,
		MinCharacters: 384,
		MinBits:       6,
	}
}

// Validate rejects thresholds the detector cannot keep bounded, or that would fire on
// every name.
func (c SubdomainEntropyConfig) Validate() error {
	switch {
	case c.Window < time.Minute:
		return errors.New("detection: subdomain entropy window must be at least 1m")
	case c.MinLabels < 2 || c.MinLabels > maxLabelThreshold:
		return errors.New("detection: subdomain entropy labels must be between 2 and 256")
	case c.MinCharacters < 1:
		return errors.New("detection: subdomain entropy characters must be at least 1")
	case c.MinBits < 1:
		return errors.New("detection: subdomain entropy bits must be at least 1")
	}
	return nil
}

// SubdomainEntropy is the detector. Build it with NewSubdomainEntropy.
type SubdomainEntropy struct {
	cfg    SubdomainEntropyConfig
	seed   maphash.Seed
	pairs  *Bounded[labelHistory]  // by client and registrable domain
	shared *Bounded[domainHistory] // by registrable domain, across clients
	drops  int64                   // counting labels a full history overwrote
}

// labelHistory is the recent generated-looking labels one client asked for under one
// domain: at most volumeBand times MinLabels of them, oldest overwritten first.
type labelHistory struct {
	labels    []seenLabel
	next      int      // the slot overwritten when full
	examples  []string // the newest labels that are not workload names
	workloads []string // the newest workload names
}

// seenLabel is one distinct subdomain. The text is not kept, only a hash of it.
type seenLabel struct {
	hash    uint64
	first   int64 // Unix nanoseconds
	bits    float32
	entropy float32
	chars   int32
	host    bool // reused or shared: a name, not a payload
	shape   labelShape
	answer  labelAnswer
}

// labelAnswer is what the upstream said about a label.
type labelAnswer uint8

const (
	answerOther labelAnswer = iota // a failure, or decided by local policy
	answerPositive
	answerNegative
	answerCount
)

func answerOf(r Record) labelAnswer {
	switch {
	case r.Action != actionAllow:
		return answerOther
	case r.Rcode == rcodeSuccess:
		return answerPositive
	case r.Rcode == rcodeNXDomain:
		return answerNegative
	}
	return answerOther
}

// domainHistory is the recent generated-looking labels of one domain and who asked first.
type domainHistory struct {
	labels []firstAsker
	next   int
}

type firstAsker struct {
	hash   uint64
	client string
	// at is the Unix nanoseconds of the query that asked it, stamped by the
	// tunnel detector to window its shared-infrastructure count.
	at int64
}

// NewSubdomainEntropy builds the detector with its state bounded by the factory's domain
// cap. The configuration must have passed Validate.
func NewSubdomainEntropy(f StateFactory, cfg SubdomainEntropyConfig) *SubdomainEntropy {
	return &SubdomainEntropy{
		cfg:    cfg,
		seed:   maphash.MakeSeed(),
		pairs:  f.Domains[labelHistory]("client_domain_labels"),
		shared: f.Domains[domainHistory]("domain_labels"),
	}
}

// Describe names the detector and its window.
func (d *SubdomainEntropy) Describe() Descriptor {
	return Descriptor{Name: entropyName, Version: entropyVersion, Window: d.cfg.Window}
}

// Structures reports both bounded maps. Drops counts labels overwritten in a full per-pair
// history while they still counted: the measured label total is then a floor.
func (d *SubdomainEntropy) Structures() []Structure {
	pairs := d.pairs.report()
	pairs.Drops = d.drops
	return []Structure{pairs, d.shared.report()}
}

// Observe counts this batch's generated-looking subdomains and returns at most one
// candidate per client and domain, measured at the last label that crossed.
func (d *SubdomainEntropy) Observe(batch []Record, _ time.Time) []Candidate {
	var out []Candidate
	raised := map[string]int{}
	for _, r := range batch {
		if r.ClientID == "" {
			continue
		}
		sub, domain, ok := splitRegistrable(r.Name)
		if !ok {
			continue
		}
		score := scoreSubdomain(sub)
		if score.bits < float64(d.cfg.MinBits) || score.entropy < entropyMinRatio {
			continue
		}
		cand, crossed := d.add(r, sub, domain, score)
		if !crossed {
			continue
		}
		key := pairKey(r.ClientID, domain)
		if i, seen := raised[key]; seen {
			out[i] = cand
			continue
		}
		raised[key] = len(out)
		out = append(out, cand)
	}
	return out
}

func pairKey(client, domain string) string { return client + "\x00" + domain }

// splitRegistrable separates a name into the part a domain's owner chose and the domain
// they registered. A name with nothing left of the registrable domain has no subdomain:
// random registered names are a different behaviour.
func splitRegistrable(name string) (sub, domain string, ok bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil || len(name) <= len(domain) {
		return "", "", false
	}
	return name[:len(name)-len(domain)-1], domain, true
}

// add records one generated-looking subdomain and measures the pair, unless the label is a
// host name.
func (d *SubdomainEntropy) add(r Record, sub, domain string, score textScore) (Candidate, bool) {
	hash := maphash.String(d.seed, sub)
	host := d.sharedWithAnother(r.ClientID, domain, hash)
	h := d.pairs.Entry(pairKey(r.ClientID, domain), func() labelHistory { return labelHistory{} })
	if known := h.find(hash); known != nil {
		known.host = known.host || host || since(r.At, known.first) >= reuseAfter
		if known.host {
			return Candidate{}, false
		}
		return d.measure(r, domain, h) // a pass that is run again must raise again
	}
	label := seenLabel{
		hash: hash, first: r.At.UnixNano(), host: host, chars: int32(score.chars), // #nosec G115 -- a name is at most 253 characters
		bits: float32(score.bits), entropy: float32(score.entropy), shape: shapeOf(sub), answer: answerOf(r),
	}
	if len(h.labels) < volumeBand*d.cfg.MinLabels {
		h.labels = append(h.labels, label)
	} else {
		if old := h.labels[h.next]; !old.host && since(r.At, old.first) <= d.cfg.Window {
			d.drops++
		}
		h.labels[h.next] = label
		h.next = (h.next + 1) % len(h.labels)
	}
	if host {
		return Candidate{}, false
	}
	if label.shape == shapeWorkload {
		h.workloads = keepExample(h.workloads, sub)
	} else {
		h.examples = keepExample(h.examples, sub)
	}
	return d.measure(r, domain, h)
}

// keepExample appends a label, dropping the oldest of a full list.
func keepExample(list []string, sub string) []string {
	if len(list) == exampleLabels {
		list = slices.Delete(list, 0, 1)
	}
	return append(list, strings.Clone(sub))
}

// since is how long before at a stored moment was.
func since(at time.Time, nanos int64) time.Duration {
	return time.Duration(at.UnixNano() - nanos)
}

func (h *labelHistory) find(hash uint64) *seenLabel {
	for i := range h.labels {
		if h.labels[i].hash == hash {
			return &h.labels[i]
		}
	}
	return nil
}

// sharedWithAnother reports whether another client already asked for this label, and if so
// stops it counting for that client too.
func (d *SubdomainEntropy) sharedWithAnother(client, domain string, hash uint64) bool {
	s := d.shared.Entry(domain, func() domainHistory { return domainHistory{} })
	first, known := s.asker(hash)
	if !known {
		s.add(firstAsker{hash: hash, client: client})
		return false
	}
	if first == client {
		return false
	}
	if other := d.pairs.At(pairKey(first, domain)); other != nil {
		if l := other.find(hash); l != nil {
			l.host = true
		}
	}
	return true
}

// asker returns the client that asked for a label first, while it is remembered.
func (s *domainHistory) asker(hash uint64) (client string, known bool) {
	for _, l := range s.labels {
		if l.hash == hash {
			return l.client, true
		}
	}
	return "", false
}

// add remembers a label, overwriting the oldest of a full history.
func (s *domainHistory) add(a firstAsker) {
	if len(s.labels) < sharedHistory {
		s.labels = append(s.labels, a)
		return
	}
	s.labels[s.next] = a
	s.next = (s.next + 1) % len(s.labels)
}

// labelTotals adds up the labels of one kind.
type labelTotals struct {
	labels, chars int
	bits, entropy float64
	answers       [answerCount]int
	first         int64
}

func (t *labelTotals) add(o labelTotals) {
	if o.labels == 0 {
		return
	}
	if t.labels == 0 || o.first < t.first {
		t.first = o.first
	}
	t.labels += o.labels
	t.chars += o.chars
	t.bits += o.bits
	t.entropy += o.entropy
	for i, n := range o.answers {
		t.answers[i] += n
	}
}

func (t *labelTotals) negativePercent() float64 {
	return 100 * float64(t.answers[answerNegative]) / float64(max(t.labels, 1))
}

// areLookups reports whether labels of one digest length were answered the way a service that
// lists some hashes answers.
func (t *labelTotals) areLookups() bool {
	return t.answers[answerPositive] > 0 && t.negativePercent() >= lookupNegativePercent
}

// total adds up the labels that still count: those without an ordinary explanation, hash
// lookups and workload names.
func (d *SubdomainEntropy) total(at time.Time, h *labelHistory) (plain, lookups, workloads labelTotals) {
	var byShape [shapeCount]labelTotals
	for _, l := range h.labels {
		if l.host || since(at, l.first) > d.cfg.Window {
			continue
		}
		one := labelTotals{labels: 1, chars: int(l.chars), bits: float64(l.bits), entropy: float64(l.entropy), first: l.first}
		one.answers[l.answer] = 1
		byShape[l.shape].add(one)
	}
	for shape, t := range byShape {
		switch {
		case labelShape(shape) == shapeWorkload:
			workloads.add(t)
		case labelShape(shape) != shapeOther && t.areLookups():
			lookups.add(t)
		default:
			plain.add(t)
		}
	}
	return plain, lookups, workloads
}

// measure compares the labels that still count with the thresholds: first those without an
// ordinary explanation, then all of them against a full history.
func (d *SubdomainEntropy) measure(r Record, domain string, h *labelHistory) (Candidate, bool) {
	plain, lookups, workloads := d.total(r.At, h)
	if plain.labels >= d.cfg.MinLabels && plain.chars >= d.cfg.MinCharacters {
		c := d.candidate(r, domain, plain, d.cfg.MinLabels, h.examples)
		c.Severity, c.Confidence = d.bands(plain.labels, plain.bits/float64(plain.labels))
		return c, true
	}
	all := plain
	all.add(lookups)
	all.add(workloads)
	full := volumeBand * d.cfg.MinLabels
	if all.labels < full || all.chars < d.cfg.MinCharacters {
		return Candidate{}, false
	}
	examples := h.examples
	if workloads.labels > lookups.labels {
		examples = h.workloads
	}
	c := d.candidate(r, domain, all, full, examples)
	c.Severity, c.Confidence = "low", "low"
	if lookups.labels > 0 {
		c.Evidence = append(c.Evidence,
			Evidence{Metric: "context_hash_lookup_labels", Value: float64(lookups.labels), Threshold: 1, Comparator: ">="},
			Evidence{Metric: "context_hash_lookup_negative_percent", Value: lookups.negativePercent(), Threshold: lookupNegativePercent, Comparator: ">="})
	}
	if workloads.labels > 0 {
		c.Evidence = append(c.Evidence,
			Evidence{Metric: "context_workload_name_labels", Value: float64(workloads.labels), Threshold: 1, Comparator: ">="})
	}
	return c, true
}

// candidate describes the labels that crossed. The caller sets severity and confidence.
func (d *SubdomainEntropy) candidate(r Record, domain string, t labelTotals, minLabels int, examples []string) Candidate {
	n := float64(t.labels)
	return Candidate{
		ClientID:      r.ClientID,
		ClientTag:     r.ClientTag,
		Domain:        strings.Clone(domain),
		WindowSeconds: int(d.cfg.Window / time.Second),
		FirstSeen:     time.Unix(0, t.first).UTC(),
		LastSeen:      r.At,
		Evidence: []Evidence{
			{Metric: "distinct_labels", Value: n, Threshold: float64(minLabels), Comparator: ">=", Examples: slices.Clone(examples)},
			{Metric: "label_characters", Value: float64(t.chars), Threshold: float64(d.cfg.MinCharacters), Comparator: ">="},
			{Metric: "mean_generated_text_bits", Value: t.bits / n, Threshold: float64(d.cfg.MinBits), Comparator: ">="},
			{Metric: "mean_entropy_ratio", Value: t.entropy / n, Threshold: entropyMinRatio, Comparator: ">="},
		},
	}
}

// bands assigns severity from volume and confidence from volume and label evidence. Neither
// severity band is high: see the comment at the top of the file.
func (d *SubdomainEntropy) bands(labels int, bits float64) (severity, confidence string) {
	volume := labels >= volumeBand*d.cfg.MinLabels
	strong := bits >= 2*float64(d.cfg.MinBits)
	severity, confidence = "low", "low"
	if volume {
		severity = "medium"
	}
	switch {
	case volume && strong:
		confidence = "high"
	case volume || strong:
		confidence = "medium"
	}
	return severity, confidence
}
