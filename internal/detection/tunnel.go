package detection

// Tunnel indicators: one client moving data through DNS under one domain.
//
// A data tunnel encodes its payload into query names and resolves them against a
// server it controls, so the shape it cannot avoid is many distinct, long,
// generated-looking subdomains of one domain from the one machine. Each signal
// alone is ordinary traffic — content hosts publish hashed labels, workload
// names carry template hashes — so the detector requires the compound: distinct
// subdomains that score as generated text (see labelscore.go), long enough on
// average, from queries that were answered. It is the volume and record-type
// mix around them that make severity: a payload tunnel keeps querying, and the
// tunnels that carry data favour TXT records.
//
// What a tunnel does not do is share. A hash looked up by two machines is a
// name both of them use, not a payload either of them sent, so a subdomain
// another client asked for stops counting for both. It does not revisit a
// chunk either: a name the client comes back to minutes later is a name it
// uses, not a payload it is moving, so a subdomain returned to stops counting
// too. And a domain whose labels look like this for many distinct clients is
// infrastructure, not a covert channel: while enough clients are asking there,
// the domain stops raising, which is what keeps a shared hashed-content
// provider quiet in a large deployment. Severity reaches high here — unlike
// subdomain entropy, which stays below it for exactly the shapes this
// detector adds on top.

import (
	"errors"
	"hash/maphash"
	"slices"
	"strings"
	"time"
)

const (
	tunnelName    = "tunnel.label_shape"
	tunnelVersion = "1"

	// recordTXT is the record type data tunnels favour for their payload
	// exchanges.
	recordTXT = 16

	// tunnelBand is how many times MinLabels of subdomains the per-pair history
	// holds and how many times MinVolume of queries the per-pair ring holds, so
	// the top band is a full history.
	tunnelBand = 4
	// tunnelSharedHistory is how many recent subdomains per registrable domain
	// are remembered to notice a second client asking for one.
	tunnelSharedHistory = 128
	// tunnelReuseAfter separates a retry, or an A and AAAA pair, from a client
	// returning to a name it already resolved. Payload chunks are sent once;
	// a hash looked up again minutes later is a name.
	tunnelReuseAfter = time.Minute
	// tunnelExamples is how many subdomains a finding quotes.
	tunnelExamples = 3
	// sharedParentClients is how many distinct clients must have asked for
	// payload-shaped names under one registrable domain before it reads as
	// shared infrastructure rather than one machine's covert channel.
	sharedParentClients = 8
	// maxTunnelLabels bounds MinLabels, and with it the per-pair history.
	maxTunnelLabels = 256
	// maxTunnelVolume bounds MinVolume, and with it the per-pair query ring.
	maxTunnelVolume = 1024
)

// TunnelConfig is the detector's enable switch and thresholds.
type TunnelConfig struct {
	Enabled bool
	// Window is how far back payload-shaped subdomains count.
	Window time.Duration
	// MinLabels is how many distinct payload-shaped subdomains under one domain
	// raise a finding. Below this a channel moves a few hundred bytes a window,
	// which is not a channel worth an analyst's time; session identifiers
	// refresh once per session, not per query, and stay well below it.
	MinLabels int
	// MinSubdomainLength is the mean characters those subdomains must carry.
	// Short chunks ride ordinary traffic; a payload needs room to move data.
	MinSubdomainLength int
	// MinBits is how many bits of evidence for generated text, over words, one
	// subdomain needs before it counts. A subdomain that mixes a readable word
	// with a short hash — the shape of a workload name — collects far less: its
	// random parts top out under ten bits. A payload label of the length this
	// detector requires reads as generated text throughout.
	MinBits int
	// MinVolume is how many of the client's payload-shaped queries under the
	// domain, inside the window, make the severity high.
	MinVolume int
	// MinTXTPercent is the share of those queries on TXT records that makes the
	// record-type mix read as a payload channel.
	MinTXTPercent int
	// MinNameLength is the mean length of the whole names that makes the
	// finding high-confidence: a tunnel's delegation sits under its own domain,
	// so the name is long beyond the payload label itself.
	MinNameLength int
}

// DefaultTunnelConfig is the shipped threshold set.
func DefaultTunnelConfig() TunnelConfig {
	return TunnelConfig{
		Enabled:            true,
		Window:             3 * time.Hour,
		MinLabels:          20,
		MinSubdomainLength: 20,
		MinBits:            10,
		MinVolume:          40,
		MinTXTPercent:      50,
		MinNameLength:      48,
	}
}

// Validate rejects thresholds the detector cannot keep bounded, or that would
// fire on every client.
func (c TunnelConfig) Validate() error {
	for _, check := range []struct {
		bad bool
		msg string
	}{
		{c.Window < time.Minute, "detection: tunnel window must be at least 1m"},
		{c.MinLabels < 2 || c.MinLabels > maxTunnelLabels, "detection: tunnel labels must be between 2 and 256"},
		{c.MinSubdomainLength < 4 || c.MinSubdomainLength > 250, "detection: tunnel subdomain length must be between 4 and 250"},
		{c.MinBits < 1, "detection: tunnel bits must be at least 1"},
		{c.MinVolume < 2 || c.MinVolume > maxTunnelVolume, "detection: tunnel volume must be between 2 and 1024"},
		{c.MinTXTPercent < 1 || c.MinTXTPercent > 100, "detection: tunnel txt percent must be between 1 and 100"},
		{c.MinNameLength < 4 || c.MinNameLength > 250, "detection: tunnel name length must be between 4 and 250"},
	} {
		if check.bad {
			return errors.New(check.msg)
		}
	}
	return nil
}

// Tunnel is the detector. Build it with NewTunnel.
type Tunnel struct {
	cfg    TunnelConfig
	seed   maphash.Seed
	pairs  *Bounded[tunnelPair]  // by client and registrable domain
	shared *Bounded[tunnelAsked] // by registrable domain, across clients
	drops  int64                 // counting subdomains a full history overwrote
}

// tunnelPair is one client's payload-shaped traffic under one registrable
// domain: a capped history of the distinct subdomains that scored as generated
// text, and a capped ring of the queries that carried them.
type tunnelPair struct {
	subs     []tunnelSub
	queries  []tunnelQuery
	next     int // the query ring slot overwritten when full
	examples []string
}

// tunnelSub is one distinct subdomain, kept by hash. Text is kept only for the
// examples a finding quotes.
type tunnelSub struct {
	hash        uint64
	first, last int64 // Unix nanoseconds
	bits        float32
	chars       int32 // characters of the subdomain, dots included
	name        int32 // characters of the whole name
	host        bool  // a name, not a payload: shared with another client, or returned to
}

// tunnelQuery is one payload-shaped query, for volume and record-type mix.
type tunnelQuery struct {
	at  int64 // Unix nanoseconds
	txt bool
}

// tunnelAsked is one registrable domain's recent first askers. Enough
// distinct clients inside the window read as shared infrastructure, a
// judgement taken again on every query so askers that stop asking age out
// of it.
type tunnelAsked struct {
	askers []firstAsker
	next   int
}

// NewTunnel builds the detector with its state bounded by the factory's caps.
// The configuration must have passed Validate.
func NewTunnel(f StateFactory, cfg TunnelConfig) *Tunnel {
	return &Tunnel{
		cfg:    cfg,
		seed:   maphash.MakeSeed(),
		pairs:  f.Domains[tunnelPair]("client_domain_subs"),
		shared: f.Domains[tunnelAsked]("domain_sub_askers"),
	}
}

// Describe names the detector and its window.
func (d *Tunnel) Describe() Descriptor {
	return Descriptor{Name: tunnelName, Version: tunnelVersion, Window: d.cfg.Window}
}

// Structures reports both bounded maps. Drops counts subdomains overwritten in
// a full per-pair history while they still counted: the measured total is then
// a floor.
func (d *Tunnel) Structures() []Structure {
	pairs := d.pairs.report()
	pairs.Drops = d.drops
	return []Structure{pairs, d.shared.report()}
}

// Observe counts this batch's payload-shaped subdomains and returns at most one
// candidate per client and domain, measured at the last query that crossed.
func (d *Tunnel) Observe(batch []Record, _ time.Time) []Candidate {
	var out []Candidate
	raised := map[string]int{}
	for _, r := range batch {
		cand, key, crossed := d.observe(r)
		if !crossed {
			continue
		}
		if i, seen := raised[key]; seen {
			out[i] = cand
			continue
		}
		raised[key] = len(out)
		out = append(out, cand)
	}
	return out
}

// observe runs one record through the gate and returns the candidate it
// crossed with, the pair it belongs to, and whether it crossed at all.
func (d *Tunnel) observe(r Record) (Candidate, string, bool) {
	if r.ClientID == "" || r.Action != actionAllow || r.Rcode != rcodeSuccess {
		return Candidate{}, "", false
	}
	sub, domain, ok := splitRegistrable(r.Name)
	if !ok || isACMEChallenge(sub) {
		return Candidate{}, "", false
	}
	score := scoreSubdomain(sub)
	if score.bits < float64(d.cfg.MinBits) || score.entropy < entropyMinRatio {
		return Candidate{}, "", false
	}
	cand, crossed := d.add(r, sub, domain, score)
	return cand, pairKey(r.ClientID, domain), crossed
}

// isACMEChallenge reports whether a subdomain begins with the ACME challenge
// label, which is deliberately random and excluded by name before scoring.
func isACMEChallenge(sub string) bool {
	label, _, _ := strings.Cut(sub, ".")
	return strings.EqualFold(label, "_acme-challenge")
}

// add records one payload-shaped query and measures the pair it belongs to.
func (d *Tunnel) add(r Record, sub, domain string, score textScore) (Candidate, bool) {
	hash := maphash.String(d.seed, sub)
	shared := d.sharedWithAnother(r.ClientID, domain, hash, r.At)
	p := d.pairs.Entry(pairKey(r.ClientID, domain), func() tunnelPair { return tunnelPair{} })
	p.push(tunnelQuery{at: r.At.UnixNano(), txt: r.QType == recordTXT}, tunnelBand*d.cfg.MinVolume)
	if known := p.find(hash); known != nil {
		known.last = r.At.UnixNano()
		if shared || r.At.UnixNano()-known.first >= int64(tunnelReuseAfter) {
			known.host = true // a retry inside the first minute is a retry; after that, a return
		}
		return d.measure(r, domain, p) // a pass that is run again must raise again
	}
	entry := tunnelSub{
		hash: hash, first: r.At.UnixNano(), last: r.At.UnixNano(),
		bits: float32(score.bits), chars: int32(len(sub)), name: int32(len(r.Name)), // #nosec G115 -- a name is at most 253 characters
		host: shared,
	}
	p.insert(entry, tunnelBand*d.cfg.MinLabels, d.cfg.Window, &d.drops)
	if shared {
		return Candidate{}, false
	}
	if len(p.examples) == tunnelExamples {
		p.examples = slices.Delete(p.examples, 0, 1)
	}
	p.examples = append(p.examples, strings.Clone(sub))
	return d.measure(r, domain, p)
}

// sharedWithAnother reports whether another client already asked for this
// subdomain, and if so marks the first asker's copy so it stops counting there
// too.
func (d *Tunnel) sharedWithAnother(client, domain string, hash uint64, at time.Time) bool {
	s := d.shared.Entry(domain, func() tunnelAsked { return tunnelAsked{} })
	for i := range s.askers {
		if s.askers[i].hash != hash {
			continue
		}
		s.askers[i].at = at.UnixNano()
		if s.askers[i].client == client {
			return false
		}
		if other := d.pairs.At(pairKey(s.askers[i].client, domain)); other != nil {
			if known := other.find(hash); known != nil {
				known.host = true
			}
		}
		return true
	}
	asker := firstAsker{hash: hash, client: strings.Clone(client), at: at.UnixNano()}
	if len(s.askers) < tunnelSharedHistory {
		s.askers = append(s.askers, asker)
		return false
	}
	s.askers[s.next] = asker
	s.next = (s.next + 1) % len(s.askers)
	return false
}

// crossed reports whether shared infrastructure under the domain should keep
// this pair quiet: while enough distinct clients have asked for payload-shaped
// names under one registrable domain inside the window, it reads as a shared
// provider — a hashed-content host — rather than one machine's covert channel.
// The count is taken again on every query, so the quiet lapses once the window
// has moved past the last of the askers.
func (d *Tunnel) crossed(domain string, at time.Time) bool {
	s := d.shared.Entry(domain, func() tunnelAsked { return tunnelAsked{} })
	cutoff := at.Add(-d.cfg.Window).UnixNano()
	seen := make(map[string]struct{}, sharedParentClients)
	for i := range s.askers {
		if s.askers[i].at < cutoff {
			continue
		}
		seen[s.askers[i].client] = struct{}{}
	}
	return len(seen) >= sharedParentClients
}

// measure totals the subdomains that still count and compares them with the
// thresholds. A domain enough distinct clients crossed under reads as
// infrastructure and raises nothing.
func (d *Tunnel) measure(r Record, domain string, p *tunnelPair) (Candidate, bool) {
	cutoff := r.At.Add(-d.cfg.Window).UnixNano()
	m := tunnelMeasure{first: r.At.UnixNano()}
	for i := range p.subs {
		s := &p.subs[i]
		if s.host || s.last < cutoff {
			continue
		}
		m.labels++
		m.chars += int64(s.chars)
		m.name += int64(s.name)
		m.bits += float64(s.bits)
		m.first = min(m.first, s.first)
	}
	if m.labels < d.cfg.MinLabels || m.chars < int64(m.labels)*int64(d.cfg.MinSubdomainLength) {
		return Candidate{}, false
	}
	if d.crossed(domain, r.At) {
		return Candidate{}, false
	}
	m.volume, m.txt = p.countWindow(cutoff)
	return d.candidate(r, domain, p, &m), true
}

// tunnelMeasure is what one pass over a pair's counting subdomains produced.
type tunnelMeasure struct {
	labels int
	chars  int64
	name   int64
	bits   float64
	first  int64
	volume int
	txt    int
}

// candidate builds the finding-to-be from the measured values.
func (d *Tunnel) candidate(r Record, domain string, p *tunnelPair, m *tunnelMeasure) Candidate {
	mean := func(total int64) float64 { return float64(total) / float64(m.labels) }
	txtShare := 0.0
	if m.volume > 0 {
		txtShare = float64(m.txt) / float64(m.volume)
	}
	severity, confidence := "medium", "medium"
	if txtShare >= float64(d.cfg.MinTXTPercent)/100 && m.volume >= d.cfg.MinVolume {
		severity = "high"
		if mean(m.name) >= float64(d.cfg.MinNameLength) {
			confidence = "high"
		}
	}
	return Candidate{
		ClientID:      r.ClientID,
		ClientTag:     r.ClientTag,
		Domain:        strings.Clone(domain),
		WindowSeconds: int(d.cfg.Window / time.Second),
		FirstSeen:     time.Unix(0, m.first).UTC(),
		LastSeen:      r.At,
		Severity:      severity,
		Confidence:    confidence,
		Evidence: []Evidence{
			{Metric: "distinct_labels", Value: float64(m.labels), Threshold: float64(d.cfg.MinLabels), Comparator: ">=", Examples: p.quoteExamples()},
			{Metric: "mean_subdomain_length", Value: mean(m.chars), Threshold: float64(d.cfg.MinSubdomainLength), Comparator: ">="},
			{Metric: "mean_generated_text_bits", Value: m.bits / float64(m.labels), Threshold: float64(d.cfg.MinBits), Comparator: ">="},
			{Metric: "txt_share", Value: txtShare, Threshold: float64(d.cfg.MinTXTPercent) / 100, Comparator: ">="},
			{Metric: "query_volume", Value: float64(m.volume), Threshold: float64(d.cfg.MinVolume), Comparator: ">="},
			{Metric: "mean_name_length", Value: mean(m.name), Threshold: float64(d.cfg.MinNameLength), Comparator: ">="},
		},
	}
}

func (p *tunnelPair) find(hash uint64) *tunnelSub {
	for i := range p.subs {
		if p.subs[i].hash == hash {
			return &p.subs[i]
		}
	}
	return nil
}

// quoteExamples returns the remembered subdomains, newest first.
func (p *tunnelPair) quoteExamples() []string {
	out := make([]string, 0, len(p.examples))
	for i := len(p.examples) - 1; i >= 0; i-- {
		out = append(out, p.examples[i])
	}
	return out
}

// insert adds one distinct subdomain, overwriting the least recently active
// entry when the history is full.
func (p *tunnelPair) insert(entry tunnelSub, cap int, window time.Duration, drops *int64) {
	if len(p.subs) < cap {
		p.subs = append(p.subs, entry)
		return
	}
	oldest := 0
	for i := range p.subs {
		if p.subs[i].last < p.subs[oldest].last {
			oldest = i
		}
	}
	if old := &p.subs[oldest]; !old.host && old.last >= entry.last-int64(window) {
		*drops++
	}
	p.subs[oldest] = entry
}

// push records one query on the ring, overwriting the oldest when full.
func (p *tunnelPair) push(q tunnelQuery, cap int) {
	if len(p.queries) < cap {
		p.queries = append(p.queries, q)
		return
	}
	p.queries[p.next] = q
	p.next = (p.next + 1) % len(p.queries)
}

// countWindow returns how many recorded queries fall inside the window and how
// many of those were TXT. A full ring reports its cap: the volume is a floor.
func (p *tunnelPair) countWindow(cutoff int64) (volume, txt int) {
	for i := range p.queries {
		if p.queries[i].at >= cutoff {
			volume++
			if p.queries[i].txt {
				txt++
			}
		}
	}
	return volume, txt
}
