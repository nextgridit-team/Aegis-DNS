package detection

// Query frequency: one client's rate of queries, measured against that client's
// own recent history.
//
// The design's test, from docs/design/detection.md: a fixed bucket ring per client,
// the recent rate in the last window against the rolling baseline before it, computed
// with robust statistics — median and median absolute deviation, not mean and variance —
// so one burst neither poisons the baseline nor hides in it. Two findings can come out:
//
//   - A change: the recent rate is at least a configured multiple of the baseline median
//     and clears it by a margin of baseline deviations. This is the weaker claim — a rate
//     alone cannot say what the traffic is — so it is low severity.
//   - An absolute band: the recent rate on its own is abnormal, whatever the client's
//     history says. This is medium severity, and it is what names the client that has been
//     busy since before the detector started.
//
// Neither comes out at an hour at which the client is usually as busy; see frequency_hours.go.
//
// Three guards keep ordinary traffic quiet. The recent rate must clear an absolute floor,
// because a quiet client can triple nothing into nothing worth naming. At least a
// configured number of the window's minutes must each carry half the floor's pace,
// because a burst — a machine booting, a browser restoring its tabs — packs its queries
// into too few minutes to be a rate; a wake burst that fans out across domains is
// breadth's finding, not this one. And a client whose observed history is shorter than
// the ring is in warm-up and raises nothing: with no baseline, everything is a change.
//
// The finding's domain is empty — the detector measures the client, not any name — and
// severity is never high, because a query rate cannot tell exfiltration from a backup.

import (
	"errors"
	"math"
	"slices"
	"time"
)

const (
	frequencyName    = "frequency.client_rate"
	frequencyVersion = "2"

	// maxFrequencyWindowMinutes and maxFrequencyHistoryMinutes bound the ring a client's
	// state can ask for, and with it the stack the measurement sorts on.
	maxFrequencyWindowMinutes  = 60
	maxFrequencyHistoryMinutes = 360
)

// FrequencyConfig is the detector's enable switch and thresholds.
type FrequencyConfig struct {
	Enabled bool
	// Window is the current window: the span the recent rate is measured over, in
	// whole minutes.
	Window time.Duration
	// History is the baseline window: the span before the current one the baseline
	// median and deviation are measured over, in whole minutes.
	History time.Duration
	// FloorRate is the queries-per-minute the recent rate must reach before any test
	// applies. A client that triples from near nothing is quiet.
	FloorRate float64
	// SustainedRate is the queries-per-minute rate that is abnormal on its own.
	SustainedRate float64
	// MinRatio is how many times the baseline median the recent rate must reach.
	MinRatio float64
	// MinMadMultiples is how many baseline deviations the recent rate must clear the
	// baseline median by.
	MinMadMultiples float64
	// MinActiveMinutes is how many of the window's minutes must each carry at least
	// half the floor's pace, so a burst does not read as a rate.
	MinActiveMinutes int
}

// DefaultFrequencyConfig is the shipped threshold set.
func DefaultFrequencyConfig() FrequencyConfig {
	return FrequencyConfig{
		Enabled:          true,
		Window:           10 * time.Minute,
		History:          50 * time.Minute,
		FloorRate:        2.5,
		SustainedRate:    3.0,
		MinRatio:         3.0,
		MinMadMultiples:  3.0,
		MinActiveMinutes: 6,
	}
}

// Validate rejects thresholds the detector cannot keep bounded, that would fire on
// chance, or that contradict each other.
func (c FrequencyConfig) Validate() error {
	if err := c.validateSpans(); err != nil {
		return err
	}
	switch {
	case c.FloorRate <= 0:
		return errors.New("detection: frequency floor must be positive")
	case c.SustainedRate < c.FloorRate:
		return errors.New("detection: frequency sustained rate must be at least the floor")
	case c.MinRatio < 1:
		return errors.New("detection: frequency ratio must be at least 1")
	case c.MinMadMultiples < 0:
		return errors.New("detection: frequency mad multiples must not be negative")
	case c.MinActiveMinutes < 1 || c.MinActiveMinutes > int(c.Window/time.Minute):
		return errors.New("detection: frequency active minutes must be between 1 and the window's minutes")
	}
	return nil
}

// validateSpans rejects windows and histories that are not whole minutes, or that
// would not fit the measurement's stack.
func (c FrequencyConfig) validateSpans() error {
	switch {
	case c.Window < time.Minute || c.Window > maxFrequencyWindowMinutes*time.Minute:
		return errors.New("detection: frequency window must be between 1m and 60m")
	case c.Window%time.Minute != 0:
		return errors.New("detection: frequency window must be whole minutes")
	case c.History < time.Minute || c.History > maxFrequencyHistoryMinutes*time.Minute:
		return errors.New("detection: frequency history must be between 1m and 360m")
	case c.History%time.Minute != 0:
		return errors.New("detection: frequency history must be whole minutes")
	}
	return nil
}

// Frequency is the detector. Build it with NewFrequency.
type Frequency struct {
	cfg            FrequencyConfig
	minutes        int // ring buckets: the window's and the history's minutes together
	windowMinutes  int
	historyMinutes int
	busyPerMinute  int // queries a minute must carry to count as active
	clients        *Bounded[clientRate]
	hours          *Bounded[clientHours] // by a hash of the client: when it was busy
	hour           int64                 // the hour old entries were last dropped in
	unsaved        map[string]bool       // memory keys changed since the last commit
}

// clientRate is one client's per-minute query counts over the ring, plus the minute
// bookkeeping the fold and the evaluation throttle keep.
type clientRate struct {
	buckets   []int // one minute per bucket, newest at minute % len
	minute    int64 // the newest minute folded, in Unix minutes; zero before the first query
	first     int64 // the oldest minute seen, in Unix minutes
	evaluated int64 // the last minute an evaluation ran for; one evaluation per minute
}

// rateMeasure is what one evaluation measured.
type rateMeasure struct {
	current   float64 // mean queries per minute over the current window
	active    int     // minutes of the window at half the floor's pace or better
	baseline  float64 // median queries per minute over the history window
	mad       float64 // median absolute deviation of that baseline
	changed   bool
	sustained bool
	earlier   earlier // the same hours on earlier days
}

// NewFrequency builds the detector with its state bounded by the factory's client cap.
// The configuration must have passed Validate.
func NewFrequency(f StateFactory, cfg FrequencyConfig) *Frequency {
	window := int(cfg.Window / time.Minute)
	history := int(cfg.History / time.Minute)
	d := &Frequency{
		cfg:            cfg,
		minutes:        window + history + 1, // the in-progress minute needs a bucket of its own
		windowMinutes:  window,
		historyMinutes: history,
		busyPerMinute:  int(math.Ceil(cfg.FloorRate / 2)),
		clients:        f.Clients[clientRate]("client_rates"),
		hours:          f.Clients[clientHours]("usual_hours"),
		unsaved:        map[string]bool{},
	}
	d.hours.onEvict = func(key string, _ clientHours) { d.unsaved[usualKey+key] = true }
	return d
}

// Describe names the detector and its window: the warm-up replay reads back far enough
// to fill the ring — the window, the history, and the minute the evaluation runs in.
func (d *Frequency) Describe() Descriptor {
	return Descriptor{Name: frequencyName, Version: frequencyVersion, Window: d.cfg.Window + d.cfg.History + time.Minute}
}

// Structures reports the bounded maps.
func (d *Frequency) Structures() []Structure {
	return []Structure{d.clients.report(), d.hours.report()}
}

// Observe folds this batch's queries and returns at most one candidate per client,
// measured at the newest minute the client reached. Refused queries are left out, as
// the other detectors leave them out: policy already answered them.
func (d *Frequency) Observe(batch []Record, _ time.Time) []Candidate {
	var out []Candidate
	raised := map[string]int{}
	for _, r := range batch {
		if r.ClientID == "" || r.Action != actionAllow {
			continue
		}
		m := r.At.Unix() / 60
		c := d.clients.Entry(r.ClientID, func() clientRate {
			return clientRate{buckets: make([]int, d.minutes)}
		})
		c.add(m, d.minutes)
		if m == c.evaluated {
			continue
		}
		c.evaluated = m
		cand, crossed := d.measure(r, c, m)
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

// add folds one query at Unix minute m into the ring, ageing out the minutes it passes.
// A record older than the ring holds is dropped: only a replay out of order offers one.
func (c *clientRate) add(m int64, n int) {
	if c.first == 0 || m < c.first {
		c.first = m
	}
	switch {
	case c.minute == 0:
		c.minute = m
		c.buckets[m%int64(n)]++
	case m > c.minute:
		if m-c.minute >= int64(n) {
			clear(c.buckets)
		} else {
			for i := c.minute + 1; i <= m; i++ {
				c.buckets[i%int64(n)] = 0
			}
		}
		c.minute = m
		c.buckets[m%int64(n)]++
	case m == c.minute:
		c.buckets[m%int64(n)]++
	case m > c.minute-int64(n):
		c.buckets[m%int64(n)]++ // a late record inside the span, folded where it fell
	}
}

// currentRate reads the ring's last complete window: the per-minute mean and the
// number of minutes that carry at least half the floor's pace.
func (d *Frequency) currentRate(c *clientRate, m int64) (float64, int) {
	n := int64(d.minutes)
	var sum, active int
	for i := 1; i <= d.windowMinutes; i++ {
		v := c.buckets[(m-int64(i))%n]
		sum += v
		if v >= d.busyPerMinute {
			active++
		}
	}
	return float64(sum) / float64(d.windowMinutes), active
}

// medianAndMad reduces a sample to its median and its median absolute deviation, the
// two robust statistics the baseline is made of.
func medianAndMad(vals []float64) (float64, float64) {
	slices.Sort(vals)
	median := (vals[(len(vals)-1)/2] + vals[len(vals)/2]) / 2
	for i, v := range vals {
		vals[i] = math.Abs(v - median)
	}
	slices.Sort(vals)
	return median, (vals[(len(vals)-1)/2] + vals[len(vals)/2]) / 2
}

// measure evaluates one client at the minute that just turned, so every minute in the
// windows it reads is complete. The current window is the Window minutes before the
// in-progress one; the baseline is the History minutes before that.
func (d *Frequency) measure(r Record, c *clientRate, m int64) (Candidate, bool) {
	n := int64(d.minutes)
	current, active := d.currentRate(c, m)
	if current < d.cfg.FloorRate || active < d.cfg.MinActiveMinutes {
		return Candidate{}, false
	}
	before := d.busyAt(r.ClientID, m, current) // kept in warm-up too: a job may begin with the client
	if m-c.first < int64(d.minutes) {
		return Candidate{}, false // warm-up: the client's observed history is shorter than the ring
	}
	var vals [maxFrequencyHistoryMinutes]float64
	h := d.historyMinutes
	for i := 1; i <= h; i++ {
		vals[i-1] = float64(c.buckets[(m-int64(d.windowMinutes)-int64(i))%n])
	}
	baseline, mad := medianAndMad(vals[:h])
	mm := rateMeasure{
		current:   current,
		active:    active,
		baseline:  baseline,
		mad:       mad,
		changed:   current >= d.cfg.MinRatio*baseline && current >= baseline+d.cfg.MinMadMultiples*mad,
		sustained: current >= d.cfg.SustainedRate,
		earlier:   before,
	}
	if !mm.changed && !mm.sustained || mm.earlier.usual() {
		return Candidate{}, false
	}
	return d.candidate(r, m, mm), true
}

// candidate states the finding the measurement crossed.
func (d *Frequency) candidate(r Record, m int64, mm rateMeasure) Candidate {
	c := Candidate{
		ClientID:      r.ClientID,
		ClientTag:     r.ClientTag,
		WindowSeconds: int((d.cfg.Window + d.cfg.History) / time.Second),
		FirstSeen:     time.Unix((m-int64(d.windowMinutes))*60, 0).UTC(),
		LastSeen:      r.At,
		Severity:      "low",
		Confidence:    "medium",
		Evidence: []Evidence{
			{Metric: "recent_queries_per_minute", Value: round2(mm.current), Threshold: d.cfg.FloorRate, Comparator: ">="},
			{Metric: "active_minutes", Value: float64(mm.active), Threshold: float64(d.cfg.MinActiveMinutes), Comparator: ">="},
		},
	}
	if mm.changed {
		c.Evidence = append(c.Evidence,
			Evidence{Metric: "baseline_median_queries_per_minute", Value: round2(mm.baseline), Threshold: round2(mm.current / d.cfg.MinRatio), Comparator: "<="},
			Evidence{Metric: "baseline_mad_queries_per_minute", Value: round2(mm.mad), Threshold: round2((mm.current - mm.baseline) / d.cfg.MinMadMultiples), Comparator: "<="},
		)
	}
	if mm.sustained {
		c.Evidence = append(c.Evidence, Evidence{
			Metric: "sustained_queries_per_minute", Value: round2(mm.current), Threshold: d.cfg.SustainedRate, Comparator: ">=",
		})
		c.Severity = "medium"
	}
	if mm.earlier.peak > 0 {
		c.Evidence = append(c.Evidence,
			Evidence{Metric: "same_hours_queries_per_minute", Value: round2(mm.earlier.peak), Threshold: 0, Comparator: ">"},
			Evidence{Metric: "earlier_days_as_busy", Value: float64(mm.earlier.days), Threshold: usualDays, Comparator: "<"},
		)
	}
	if mm.earlier.days+mm.earlier.weeks > 0 {
		c.Severity, c.Confidence = "low", "low" // it may be a routine that has just begun
	}
	if mm.baseline == 0 && mm.mad == 0 {
		c.Confidence = "low" // a silent baseline: only the floor was crossed, and a rate that starts is not yet a change
	}
	return c
}

// round2 keeps evidence readable: a rate is a ratio of small integers, and its decimals
// beyond the second say nothing an operator can check.
func round2(x float64) float64 {
	return math.Round(x*100) / 100
}
