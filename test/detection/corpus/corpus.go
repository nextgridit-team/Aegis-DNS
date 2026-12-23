// Package corpus generates the labelled synthetic query corpus the detection
// evaluation harness scores detectors against.
//
// The corpus is a deterministic function of one seed: the same seed produces
// byte-identical records, so a detector's score is reproducible and a threshold
// change that moves a score is the change, not the corpus. The generator emits
// one client per behaviour instance — seven attack behaviours (tunnelling,
// DGA-like random names, fixed-interval beaconing, abnormal query frequency,
// subdomain breadth, new-destination bursts, and retries against a blocked
// name) and nine benign look-alikes (CDN and cloud names, telemetry, software
// updates, mail authentication and blocklist lookups, reverse DNS, service
// discovery, internationalized names, plain browsing, and an ad page behind a
// block list) — because the interesting question for a detector is not
// whether it fires on obvious traffic but whether it can tell the attack shape
// from the benign shape that shares it.
//
// Clients are split into a tuning set and a held-out set by a deterministic
// rule (the last two of every five instances of every behaviour), so both
// splits contain every behaviour and a score measured on one is comparable
// to the other. The split is the point of the harness: tuning a detector on
// the tuning split and confirming on the held-out split is the whole
// discipline.
//
// Two more splits have their own behaviours: the challenge split (challenge.go)
// holds unseen shapes, and the history split (history.go) holds clients with more
// than two weeks of records.
package corpus

import (
	"cmp"
	"fmt"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// Split names one of the corpus's disjoint client sets.
type Split string

const (
	// Tuning is the set threshold changes may be judged against.
	Tuning Split = "tuning"
	// HeldOut is the set a score is confirmed on after tuning.
	HeldOut Split = "held-out"
)

// behaviours is the corpus's vocabulary: every behaviour instance the
// generator emits, attack and benign. The order is part of the seed's
// contract — inserting or reordering entries changes every corpus — so
// additions go at the end of the list.
var behaviours = []behaviour{
	{name: "tunnel", attack: true, emit: emitTunnel},
	{name: "dga", attack: true, emit: emitDGA},
	{name: "beacon", attack: true, emit: emitBeacon},
	{name: "frequency", attack: true, emit: emitFrequency},
	{name: "breadth", attack: true, emit: emitBreadth},
	{name: "newdest", attack: true, emit: emitNewDest},
	{name: "cdn", attack: false, emit: emitCDN},
	{name: "telemetry", attack: false, emit: emitTelemetry},
	{name: "updates", attack: false, emit: emitUpdates},
	{name: "mailauth", attack: false, emit: emitMailAuth},
	{name: "reversedns", attack: false, emit: emitReverseDNS},
	{name: "discovery", attack: false, emit: emitDiscovery},
	{name: "idn", attack: false, emit: emitIDN},
	{name: "browsing", attack: false, emit: emitBrowsing},
	// A blocked name kept alive by retries, and the ad page behind a block list
	// that shares its shape; see corpus_blocked.go.
	{name: "blockedretry", attack: true, emit: emitBlockedRetry},
	{name: "adblocked", attack: false, emit: emitAdBlocked},
}

// instancesPerBehaviour is how many clients each behaviour gets. The last
// two of every five are held out, so each behaviour contributes three tuning
// clients and two held-out clients.
const instancesPerBehaviour = 5

// window is the wall-clock span every split but history covers. Detectors see
// `now` values inside it; a detector whose window is longer reads as warming.
const window = 3 * time.Hour

// Client is one behaviour instance: a synthetic source with a binding, a
// label, and the records that behaviour produced.
type Client struct {
	// ID is the client binding id, e.g. "desk-41".
	ID string
	// Tag is the client tag the binding carries.
	Tag string
	// Behaviour names the behaviour that generated this client.
	Behaviour string
	// Attack is the label: true for attack behaviours, false for benign
	// look-alikes. A candidate raised about this client is a true positive
	// when Attack is true and a false positive when it is false.
	Attack bool
	// Records is the client's queries, in recorded order.
	Records []detection.Record
}

// Corpus is the generated corpus: both splits, disjoint by construction.
type Corpus struct {
	// Seed is the seed the corpus was generated from.
	Seed int64
	// Tuning and HeldOut are the disjoint client sets.
	Tuning  []Client
	HeldOut []Client
	// Challenge is the set of unseen shapes, disjoint from both. See challenge.go.
	Challenge []Client
	// History is the set of clients with more than two weeks of records. See history.go.
	History []Client
}

// Split returns one split's clients.
func (c *Corpus) Split(s Split) []Client {
	switch s {
	case Tuning:
		return c.Tuning
	case HeldOut:
		return c.HeldOut
	case Challenge:
		return c.Challenge
	case History:
		return c.History
	default:
		return nil
	}
}

// Generate builds the corpus for one seed. The result depends on nothing
// else: no clock, no network, no environment. Two calls with the same seed
// return equal corpora.
func Generate(seed int64) *Corpus {
	// #nosec G404 -- the corpus is a deterministic function of its seed:
	// reproducibility is the harness's contract, and no security decision
	// reads this stream.
	rng := rand.New(rand.NewSource(seed))
	c := &Corpus{Seed: seed}
	tagCycle := []string{"staff", "media", "guest", "iot"}
	for _, b := range behaviours {
		for i := 0; i < instancesPerBehaviour; i++ {
			client := Client{
				ID:        fmt.Sprintf("desk-%d", 41+len(c.Tuning)+len(c.HeldOut)),
				Tag:       tagCycle[(len(c.Tuning)+len(c.HeldOut))%len(tagCycle)],
				Behaviour: b.name,
				Attack:    b.attack,
			}
			start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
			client.Records = b.emit(rng, start, window)
			if i%5 >= 3 {
				c.HeldOut = append(c.HeldOut, client)
			} else {
				c.Tuning = append(c.Tuning, client)
			}
		}
	}
	c.Challenge = generateChallenge(seed, 41+len(c.Tuning)+len(c.HeldOut))
	c.History = generateHistory(seed)
	// Interleave the two splits' client numbering by regenerating nothing:
	// ids were assigned in generation order, so both splits carry a stable,
	// disjoint set of ids. Order each split's clients the same way for stable
	// output.
	for _, split := range [][]Client{c.Tuning, c.HeldOut} {
		sort.Slice(split, func(i, j int) bool {
			return split[i].ID < split[j].ID
		})
	}
	return c
}

// Records returns one split's records globally ordered the way the runtime
// would read them: ascending id, ids assigned in timestamp order so the
// sequence is also chronological. Per-client order is preserved.
func (c *Corpus) Records(s Split) []detection.Record {
	clients := c.Split(s)
	// place says where a record is and when it was asked. Sorting places instead of records
	// moves a fifth of the memory. No two are equal, so the order is total.
	type place struct {
		at             int64 // Unix nanoseconds
		client, record int32
	}
	var places []place
	for ci, cl := range clients {
		for ri, r := range cl.Records {
			places = append(places, place{at: r.At.UnixNano(), client: int32(ci), record: int32(ri)}) // #nosec G115 -- far below the limit
		}
	}
	slices.SortFunc(places, func(a, b place) int {
		return cmp.Or(cmp.Compare(a.at, b.at), cmp.Compare(a.client, b.client), cmp.Compare(a.record, b.record))
	})
	out := make([]detection.Record, len(places))
	for i, p := range places {
		cl := &clients[p.client]
		out[i] = cl.Records[p.record]
		out[i].ID, out[i].ClientID, out[i].ClientTag = int64(i+1), cl.ID, cl.Tag
	}
	return out
}

// query is the shape every behaviour emits through: one name lookup at one
// moment. Behaviours set QType, Rcode and Action explicitly so a reader of
// the generator sees the intent at the emission site.
type query struct {
	name  string
	qtype uint16
	rcode int
	at    time.Time
}

func records(qs []query) []detection.Record {
	// ClientID and ClientTag are stamped by Records, which knows the client;
	// emission sites stay about the behaviour.
	out := make([]detection.Record, len(qs))
	for i, q := range qs {
		out[i] = detection.Record{
			At:     q.at,
			Name:   q.name,
			QType:  q.qtype,
			Rcode:  q.rcode,
			Action: "allow",
		}
	}
	return out
}

// emitFn generates one client's queries for one behaviour. It receives the
// seeded generator and the window's start and length; the client's identity
// is stamped by Records, which knows the client, so emitters stay about the
// behaviour.
type emitFn func(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record

// behaviour is one entry in the corpus's vocabulary: its name, its label, and
// the generator that emits one client's records for it.
type behaviour struct {
	name   string
	attack bool
	emit   emitFn
	// shared marks a challenge or history behaviour whose clients ask for the same names. How many
	// clients do is part of the case, so it always gets sharedInstances of them.
	shared bool
	// single gives a challenge behaviour one client a corpus, to save room.
	single bool
}

// label returns a deterministic pseudo-random label: base32-shaped, which is
// what encoded payloads look like and what CDN hashes are compared against.
func label(rng *rand.Rand, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return string(b)
}

func hexish(rng *rand.Rand, n int) string {
	const hex = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = hex[rng.Intn(len(hex))]
	}
	return string(b)
}

// jitter spreads an event inside one interval slice, so periods are fixed but
// timestamps are not exactly on the beat.
func jitter(rng *rand.Rand, t time.Time, slice time.Duration) time.Time {
	return t.Add(time.Duration(rng.Int63n(int64(slice))))
}

func emitTunnel(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// One parent, many distinct high-entropy labels: the tunnel shape. The
	// parent itself is unremarkable so the shape is the only signal.
	parent := label(rng, 8) + ".cdn-provider.example."
	var qs []query
	n := 90
	for i := 0; i < n; i++ {
		qs = append(qs, query{
			name:  label(rng, 24+rng.Intn(16)) + "." + parent,
			qtype: 16, // TXT carries the payload in real tunnels
			rcode: 0,
			at:    jitter(rng, start.Add(span*time.Duration(i)/time.Duration(n)), span/time.Duration(n)),
		})
	}
	return records(qs)
}

func emitDGA(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Distinct random-looking second-level names, almost all NXDOMAIN: the
	// DGA shape. Every name is unique — repeats would be a different
	// behaviour.
	tlds := []string{"com", "net", "biz", "info", "xyz"}
	var qs []query
	n := 120
	for i := 0; i < n; i++ {
		rcode := 0
		if i%8 != 0 { // most DGA names never resolve
			rcode = 3
		}
		qs = append(qs, query{
			name:  label(rng, 6+rng.Intn(10)) + "." + tlds[rng.Intn(len(tlds))],
			qtype: 1,
			rcode: rcode,
			at:    jitter(rng, start.Add(span*time.Duration(i)/time.Duration(n)), span/time.Duration(n)),
		})
	}
	return records(qs)
}

func emitBeacon(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// One name, fixed interval, for the whole window: the beacon shape. The
	// interval is a fixed 60s with sub-second jitter, so the period is the
	// signal a fixed-interval detector should find.
	name := "updates." + label(rng, 6) + ".example."
	var qs []query
	for t := start; t.Before(start.Add(span)); t = t.Add(60 * time.Second) {
		qs = append(qs, query{
			name:  name,
			qtype: 1,
			rcode: 0,
			at:    jitter(rng, t, 500*time.Millisecond),
		})
	}
	return records(qs)
}

func emitFrequency(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A high, sustained query rate over ordinary names: the frequency shape.
	// The names are deliberately boring — rate is the only signal.
	bases := []string{"search.example.", "mail.example.", "cdn.example.", "api.example.", "news.example."}
	var qs []query
	n := 700
	for i := 0; i < n; i++ {
		qs = append(qs, query{
			name:  bases[rng.Intn(len(bases))],
			qtype: 1,
			rcode: 0,
			at:    start.Add(span * time.Duration(i) / time.Duration(n)),
		})
	}
	return records(qs)
}

func emitBreadth(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Many distinct subdomain labels under one parent: the breadth shape.
	// Labels are dictionary-ish, not high-entropy, so breadth alone is the
	// signal a distinct-label detector should find.
	parent := "internal." + label(rng, 6) + ".example."
	words := []string{"wiki", "jenkins", "grafana", "staging", "backup", "wiki2", "test", "mail",
		"vpn", "docs", "ci", "cache", "db", "proxy", "logs", "metrics", "auth", "admin",
		"store", "pay", "chat", "files", "git", "hr", "vpn2", "iot", "lab", "qa"}
	var qs []query
	n := len(words)
	for i := 0; i < n; i++ {
		qs = append(qs, query{
			name:  words[i] + "." + parent,
			qtype: 1,
			rcode: 0,
			at:    jitter(rng, start.Add(span*time.Duration(i)/time.Duration(n)), span/time.Duration(n)),
		})
	}
	return records(qs)
}

func emitNewDest(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A stable baseline of the same few names, then a burst of distinct new
	// names in the last third of the window: the new-destination shape. The
	// baseline is what a new-for-client detector must have seen first.
	baseline := []string{"search.example.", "mail.example.", "calendar.example."}
	var qs []query
	third := span / 3
	for t := start; t.Before(start.Add(2 * third)); t = t.Add(90 * time.Second) {
		for _, b := range baseline {
			qs = append(qs, query{name: b, qtype: 1, rcode: 0, at: jitter(rng, t, 30*time.Second)})
		}
	}
	n := 40
	for i := 0; i < n; i++ {
		qs = append(qs, query{
			name:  label(rng, 7) + "-" + label(rng, 5) + ".example.",
			qtype: 1,
			rcode: 0,
			at:    jitter(rng, start.Add(2*third+third*time.Duration(i)/time.Duration(n)), third/time.Duration(n)),
		})
	}
	return records(qs)
}

func emitCDN(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// CDN and cloud names: hashed distribution labels that look like encoded
	// payloads to a label-shape test. The same handful of names repeats —
	// that is what cache-warming traffic does — and the labels stay fixed
	// per client for the same reason.
	names := []string{
		"d" + hexish(rng, 14) + ".cloudfront.example.",
		hexish(rng, 10) + ".blob.core.windows.example.",
		"cdn." + label(rng, 6) + ".fastly.example.",
		"r" + hexish(rng, 8) + "---sn-" + hexish(rng, 4) + ".gvt1.example.",
		hexish(rng, 12) + ".storage.googleapis.example.",
	}
	var qs []query
	n := 60
	for i := 0; i < n; i++ {
		qs = append(qs, query{
			name:  names[i%len(names)],
			qtype: 1,
			rcode: 0,
			at:    jitter(rng, start.Add(span*time.Duration(i)/time.Duration(n)), span/time.Duration(n)),
		})
	}
	return records(qs)
}

func emitTelemetry(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Periodic telemetry endpoints: several endpoints on their own regular
	// cadences, interleaved. To a fixed-interval test this is beaconing with
	// more names — the look-alike a beacon detector must not fire on.
	endpoints := []string{
		"browser.pipe.aria.telemetry.example.",
		"mobile.events.data.example.",
		"vortex.data.example.",
		"settings-win.data.example.",
	}
	var qs []query
	// Four endpoints, each every five minutes, offset by a minute: a busy
	// but ordinary cadence.
	for t := start; t.Before(start.Add(span)); t = t.Add(5 * time.Minute) {
		for ei, e := range endpoints {
			qs = append(qs, query{
				name:  e,
				qtype: 1,
				rcode: 0,
				at:    jitter(rng, t.Add(time.Duration(ei)*time.Minute), 30*time.Second),
			})
		}
	}
	return records(qs)
}

func emitUpdates(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Software-update traffic: a small fixed set of update and mirror names,
	// version-stamped cache-busting labels, and a poll cadence clustered
	// around session start. Distinct-looking labels per poll are the
	// look-alike; the fixed hosts are the tell.
	var qs []query
	hosts := []string{
		"archive.ubuntu.example.",
		"security.ubuntu.example.",
		"dl.google.example.",
		"mirrors.fedoraproject.example.",
	}
	for t := start; t.Before(start.Add(span)); t = t.Add(20 * time.Minute) {
		host := hosts[rng.Intn(len(hosts))]
		// A versioned path label: distinct, but the same host.
		qs = append(qs, query{
			name:  "v" + fmt.Sprint(rng.Intn(90)+10) + "-" + hexish(rng, 6) + "." + host,
			qtype: 1,
			rcode: 0,
			at:    jitter(rng, t, 2*time.Minute),
		})
		qs = append(qs, query{
			name:  host,
			qtype: 28, // AAAA alongside A, as modern updaters do
			rcode: 0,
			at:    jitter(rng, t, 2*time.Minute),
		})
	}
	return records(qs)
}

func emitMailAuth(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Mail authentication and blocklist lookups: TXT records for SPF and
	// DMARC, MX on send, and DNSBL reverse-IP probes under well-known
	// blocklist zones. The reversed-quad labels under a blocklist zone are
	// the tunnel look-alike — encoded-looking labels under a fixed parent —
	// which is exactly why this behaviour is in the corpus.
	zones := []string{"zen.spamhaus.example.", "b.barracuda.example.", "bl.spamcop.example."}
	var qs []query
	for i := 0; i < 50; i++ {
		t := jitter(rng, start.Add(span*time.Duration(i)/time.Duration(50)), span/time.Duration(50))
		switch i % 5 {
		case 0, 1: // SPF and DMARC on the sender's domain
			qs = append(qs, query{name: "example.org.", qtype: 16, rcode: 0, at: t})
			qs = append(qs, query{name: "_dmarc.example.org.", qtype: 16, rcode: 0, at: t})
			qs = append(qs, query{name: "sel" + fmt.Sprint(rng.Intn(4)) + "._domainkey.example.org.", qtype: 16, rcode: 0, at: t})
		case 2: // MX on send
			qs = append(qs, query{name: "example.org.", qtype: 15, rcode: 0, at: t})
		default: // blocklist probe: reversed quads under the zone
			rev := fmt.Sprintf("%d.%d.%d.%d.%s",
				rng.Intn(256), rng.Intn(256), rng.Intn(256), rng.Intn(256),
				zones[rng.Intn(len(zones))])
			qs = append(qs, query{name: rev, qtype: 1, rcode: 0, at: t})
		}
	}
	return records(qs)
}

func emitReverseDNS(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Reverse DNS: in-addr.arpa and ip6.arpa lookups. The nibble-reversed
	// IPv6 labels are long, uniform-alphabet strings under a fixed suffix —
	// the closest benign thing to an encoded payload, which is why reverse
	// DNS belongs in a corpus that judges label-shape detectors.
	var qs []query
	for i := 0; i < 45; i++ {
		t := jitter(rng, start.Add(span*time.Duration(i)/time.Duration(45)), span/time.Duration(45))
		if i%3 == 2 {
			// IPv6 reverse: 32 nibbles reversed, then ip6.arpa.
			var nibs []string
			for n := 0; n < 32; n++ {
				nibs = append(nibs, fmt.Sprintf("%x", rng.Intn(16)))
			}
			qs = append(qs, query{
				name:  strings.Join(nibs, ".") + ".ip6.arpa.",
				qtype: 12,
				rcode: 0,
				at:    t,
			})
		} else {
			qs = append(qs, query{
				name: fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.",
					rng.Intn(256), rng.Intn(256), rng.Intn(256), rng.Intn(256)),
				qtype: 12,
				rcode: 0,
				at:    t,
			})
		}
	}
	return records(qs)
}

func emitDiscovery(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Service discovery: SRV records under service-prefixed labels, plus
	// site-local names. Many distinct labels under a few parents — the
	// breadth look-alike — with the underscore service prefix as the tell.
	services := []string{"_ldap._tcp", "_kerberos._udp", "_http._tcp", "_https._tcp",
		"_sip._tcp", "_minecraft._tcp", "_imaps._tcp", "_printers._tcp"}
	parents := []string{"example.org.", "site.corp.example.", label(rng, 5) + ".internal.example."}
	var qs []query
	for i := 0; i < 40; i++ {
		t := jitter(rng, start.Add(span*time.Duration(i)/time.Duration(40)), span/time.Duration(40))
		qs = append(qs, query{
			name:  services[rng.Intn(len(services))] + "." + parents[rng.Intn(len(parents))],
			qtype: 33,
			rcode: 0,
			at:    t,
		})
	}
	return records(qs)
}

func emitIDN(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Internationalized names in their punycode wire form: xn-- labels that
	// read as encoded data to a label-shape test and are a plain
	// romanization to a person. Fixed small set, ordinary cadence.
	names := []string{
		"xn--n3h.com.",
		"xn--fiqs8s.com.",
		"xn--80ak6aa92e.com.",
		"xn--mnchen-3ya.example.",
		"xn--caf-dma.com.",
	}
	var qs []query
	for i := 0; i < 30; i++ {
		qs = append(qs, query{
			name:  names[i%len(names)],
			qtype: 1,
			rcode: 0,
			at:    jitter(rng, start.Add(span*time.Duration(i)/time.Duration(30)), span/time.Duration(30)),
		})
	}
	return records(qs)
}

func emitBrowsing(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Plain browsing: a handful of ordinary names at an ordinary rate. The
	// control group — every detector should leave this client alone.
	names := []string{
		"search.example.", "news.example.", "docs.example.", "weather.example.",
		"maps.example.", "shop.example.", "forum.example.", "video.example.",
	}
	var qs []query
	n := 50
	for i := 0; i < n; i++ {
		qs = append(qs, query{
			name:  names[rng.Intn(len(names))],
			qtype: 1,
			rcode: 0,
			at:    jitter(rng, start.Add(span*time.Duration(i)/time.Duration(n)), span/time.Duration(n)),
		})
	}
	return records(qs)
}

// Behaviour returns the named behaviour's attack label, for tests that assert
// the corpus's own bookkeeping.
func (c *Corpus) Behaviour(name string) (attack bool, ok bool) {
	for _, b := range behaviours {
		if b.name == name {
			return b.attack, true
		}
	}
	return false, false
}

// Total returns the record count across every split.
func (c *Corpus) Total() int {
	n := 0
	for _, split := range [][]Client{c.Tuning, c.HeldOut, c.Challenge, c.History} {
		for _, cl := range split {
			n += len(cl.Records)
		}
	}
	return n
}

// String renders a one-line summary for command output.
func (c *Corpus) String() string {
	return fmt.Sprintf("seed=%d clients=%d+%d+%d+%d records=%d behaviours=%d+%d+%d",
		c.Seed, len(c.Tuning), len(c.HeldOut), len(c.Challenge), len(c.History), c.Total(),
		len(behaviours), len(challengeBehaviours), len(historyBehaviours))
}
