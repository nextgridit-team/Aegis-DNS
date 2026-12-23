package detection

// Repeated blocked attempts: a client that keeps asking for a name policy blocks.
//
// A block stops one query. A client that comes back to the blocked name, minutes
// apart, for hours, is not confused — a stub resolver gives up in seconds — and the
// issue it usually serves is still live: the machine is probably still compromised,
// and the block list is the only thing standing between it and its command channel.
// What an operator needs to judge that is one record per client and domain: how
// many attempts, since when until when, and which policy kept blocking them.
//
// The counting rule keeps stub retries out. An A and an AAAA for the same name, and
// the retransmissions behind them, arrive within seconds of each other and count as
// one attempt; a counted attempt is a new minute, at least a quiet spell after the
// last one counted, so a burst counts once whatever minute boundary it crosses. A
// loop that retries every minute for hours is persistence, whatever wrote it, and
// counts every time.
//
// An attempt counts while it is inside the window of the newest one. A run that
// outgrows the window starts again from its newest attempt, so a persistence that
// lasts for days raises continuously, and the finding's numbers describe its most
// recent window, not a growing lifetime.
//
// The domain is the registered domain of the name the client asked for, never the
// target a CNAME rule would have sent it to: a block reached through a CNAME is
// attributed to the asked name. The blocking rule is carried as evidence — the
// policy that blocked the queries, which an operator resolves through the policy
// surface to see whether it was a feed, a manual block, or a containment.
//
// Its findings are of low severity: a block is already in force, and the finding is
// the observation that the client is still trying. An advertising page that ignores
// a block list shares this shape; the blocking rule is what tells the two apart.

import (
	"errors"
	"slices"
	"time"
)

const (
	blockRetriesName    = "block.repeated_attempts"
	blockRetriesVersion = "1"

	// blockRetriesExamples is how many distinct blocking rules a finding quotes.
	blockRetriesExamples = 3

	// blockRetryGap is the quiet spell that separates one counted attempt from a
	// stub resolver's retransmissions. A counted attempt is a new minute at least
	// this long after the last one counted: an A and an AAAA pair with its
	// retransmissions stays inside it, whatever minute boundary the burst crosses,
	// while a loop that retries every minute counts every time.
	blockRetryGap = 45 * time.Second
)

// BlockRetriesConfig is the detector's enable switch and thresholds.
type BlockRetriesConfig struct {
	Enabled bool
	// Window is how far back attempts count: a run older than this behind the
	// newest attempt starts again from the newest one.
	Window time.Duration
	// MinAttempts is how many counted attempts raise a finding.
	MinAttempts int
	// MinSpan is the span from the first to the last counted attempt a finding
	// requires, so one noisy minute and a fast burst do not raise.
	MinSpan time.Duration
}

// DefaultBlockRetriesConfig is the shipped threshold set. Six counted attempts over
// half an hour is beyond every stub resolver's retry cycle and every transient
// application error; a blocked name asked for on that schedule for a day is not.
func DefaultBlockRetriesConfig() BlockRetriesConfig {
	return BlockRetriesConfig{Enabled: true, Window: 24 * time.Hour, MinAttempts: 6, MinSpan: 30 * time.Minute}
}

// Validate rejects a window the runtime could not replay after a restart, and
// thresholds no blocked retry loop or no persistence could reach.
func (c BlockRetriesConfig) Validate() error {
	switch {
	case c.Window < time.Hour || c.Window > 7*day:
		return errors.New("detection: the blocked-attempt window must be between 1h and 168h")
	case c.MinAttempts < 2 || c.MinAttempts > 1440:
		return errors.New("detection: blocked attempts must be between 2 and 1440")
	case c.MinSpan < time.Minute || c.MinSpan > c.Window:
		return errors.New("detection: the blocked-attempt span must be between 1m and the window")
	}
	return nil
}

// BlockRetries is the detector. Build it with NewBlockRetries.
type BlockRetries struct {
	cfg BlockRetriesConfig

	// attempts is keyed by client and domain: one entry per pair whose blocked
	// attempts are being counted.
	attempts *Bounded[blockedAttempt]
}

// blockedAttempt is one client's counted attempts at one domain.
type blockedAttempt struct {
	first, last int64 // Unix seconds of the first and last counted attempt
	counted     int64 // Unix seconds of the newest counted attempt
	minute      int64 // Unix minute of the newest counted attempt
	count       int   // attempts past the retry gap
	rules       []string
}

// absorb folds one blocked query into the pair's attempt count.
func (a *blockedAttempt) absorb(at int64, window int64, rule string) {
	if at-a.first >= window {
		// The run outgrew the window, or the pair went quiet for one: the
		// attempts before it no longer count.
		*a = blockedAttempt{}
	}
	if m := at / 60; m != a.minute && at-a.counted >= int64(blockRetryGap/time.Second) {
		if a.count++; a.count == 1 {
			a.first = at
		}
		a.minute, a.counted = m, at
		a.last = at
	}
	if rule != "" && !slices.Contains(a.rules, rule) && len(a.rules) < blockRetriesExamples {
		a.rules = append(a.rules, rule)
	}
}

// crossed reports whether the pair's counted attempts pass the thresholds.
func (a blockedAttempt) crossed(minAttempts int, span int64) bool {
	return a.count >= minAttempts && a.last-a.first >= span
}

// NewBlockRetries builds the detector. Its map comes from the runtime's factory.
func NewBlockRetries(state StateFactory, cfg BlockRetriesConfig) *BlockRetries {
	return &BlockRetries{
		cfg:      cfg,
		attempts: state.Domains[blockedAttempt]("blocked_attempts"),
	}
}

// Describe names the detector. The window is what the replay after a restart must
// cover: a run longer than it is re-raised from its newest attempt.
func (d *BlockRetries) Describe() Descriptor {
	return Descriptor{Name: blockRetriesName, Version: blockRetriesVersion, Window: d.cfg.Window}
}

// Structures reports the bounded state.
func (d *BlockRetries) Structures() []Structure {
	return []Structure{d.attempts.report()}
}

// Observe counts blocked attempts and raises the client-and-domain pairs that keep
// making them.
func (d *BlockRetries) Observe(batch []Record, _ time.Time) []Candidate {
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
	window := int64(d.cfg.Window / time.Second)
	span := int64(d.cfg.MinSpan / time.Second)
	for _, r := range batch {
		if r.ClientID == "" || r.Action == actionAllow {
			continue
		}
		_, domain, ok := registeredName(r.Name)
		if !ok {
			continue
		}
		key := stableHash(r.ClientID) + domain
		a := d.attempts.Entry(key, func() blockedAttempt { return blockedAttempt{} })
		a.absorb(r.At.Unix(), window, r.RuleID)
		if !a.crossed(d.cfg.MinAttempts, span) {
			continue
		}
		add(d.candidate(r, domain, *a))
	}
	return out
}

// candidate states one pair's counted attempts.
func (d *BlockRetries) candidate(r Record, domain string, a blockedAttempt) Candidate {
	c := Candidate{
		ClientID: r.ClientID, ClientTag: r.ClientTag, Domain: domain,
		WindowSeconds: int(d.cfg.Window / time.Second),
		FirstSeen:     time.Unix(a.first, 0).UTC(), LastSeen: r.At,
		Severity: "low", Confidence: "low",
		Evidence: []Evidence{
			{Metric: "blocked_attempts", Value: float64(a.count), Threshold: float64(d.cfg.MinAttempts), Comparator: ">="},
			{Metric: "attempt_span_minutes", Value: float64((a.last - a.first) / 60), Threshold: d.cfg.MinSpan.Minutes(), Comparator: ">="},
		},
	}
	if a.count >= 2*d.cfg.MinAttempts {
		c.Confidence = "medium"
	}
	if len(a.rules) > 0 {
		c.Evidence = append(c.Evidence, Evidence{
			Metric: "blocking_rules", Value: float64(len(a.rules)), Threshold: 1, Comparator: ">=",
			Examples: a.rules,
		})
	}
	return c
}
