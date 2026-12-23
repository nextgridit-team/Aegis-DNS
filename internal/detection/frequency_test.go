package detection

import (
	"strconv"
	"testing"
	"time"
)

func newFrequency() *Frequency {
	return NewFrequency(StateFactory{MaxClients: 8, MaxDomains: 64}, DefaultFrequencyConfig())
}

// minuteCounts builds one client's queries from per-minute counts, spread evenly inside
// each minute: full control of every bucket the ring will hold.
func minuteCounts(client string, start time.Time, counts []int) []Record {
	var out []Record
	for i, n := range counts {
		for k := 0; k < n; k++ {
			at := start.Add(time.Duration(i)*time.Minute + time.Duration(k)*(time.Minute/time.Duration(max(n, 1))))
			out = append(out, Record{
				At: at, ClientID: client, ClientTag: "staff",
				Name: "www.example.", QType: 1, Rcode: 0, Action: "allow",
			})
		}
	}
	return out
}

// alternating builds a minute-counts slice that alternates a and b, n minutes long.
func alternating(n, a, b int) []int {
	out := make([]int, n)
	for i := range out {
		if i%2 == 0 {
			out[i] = a
		} else {
			out[i] = b
		}
	}
	return out
}

func concat(counts ...[]int) []int {
	out := []int{}
	for _, c := range counts {
		out = append(out, c...)
	}
	return out
}

// TestAFrequencyChangeRaisesAndExplainsItself feeds one client whose quiet, even
// baseline doubles-plus into a rate the floor accepts but the absolute band does not:
// the change test alone crosses, at low severity, with the numbers it crossed by.
func TestAFrequencyChangeRaisesAndExplainsItself(t *testing.T) {
	d := newFrequency()
	counts := concat(
		alternating(60, 1, 0), // thirty queries in an hour: median 0.5, mad 0.5
		alternating(20, 3, 2), // twenty minutes at 2.5 per minute on average
	)
	got := d.Observe(minuteCounts("c1", entropyStart, counts), time.Time{})
	if len(got) != 1 {
		t.Fatalf("one changed client raised %d candidates, want 1", len(got))
	}
	c := got[0]
	if c.ClientID != "c1" || c.Domain != "" || c.Severity != "low" || c.Confidence != "medium" {
		t.Fatalf("candidate %+v does not describe the change", c)
	}
	e := evidenceOf(c)
	if len(e) != 4 {
		t.Fatalf("evidence %+v has %d rows, want the recent rate, active minutes and the two baseline rows", c.Evidence, len(e))
	}
	if e["recent_queries_per_minute"].Value != 2.5 || e["recent_queries_per_minute"].Threshold != 2.5 {
		t.Errorf("recent rate %+v", e["recent_queries_per_minute"])
	}
	if e["active_minutes"].Value != 10 || e["active_minutes"].Threshold != 6 {
		t.Errorf("active minutes %+v", e["active_minutes"])
	}
	if e["baseline_median_queries_per_minute"].Value != 0.5 || e["baseline_mad_queries_per_minute"].Value != 0.5 {
		t.Errorf("baseline %+v %+v", e["baseline_median_queries_per_minute"], e["baseline_mad_queries_per_minute"])
	}
	if e["sustained_queries_per_minute"].Value != 0 {
		t.Errorf("a 2.5 rate carried a sustained row: %+v", e["sustained_queries_per_minute"])
	}
	if !c.FirstSeen.Equal(entropyStart.Add(61 * time.Minute)) {
		t.Errorf("first seen %s, want the minute the crossing window began", c.FirstSeen)
	}
}

// TestASteadyHighRateRaisesThroughTheBand covers the client that has been busy since
// before the detector started: no baseline change to measure, so only the absolute band
// can name it, at medium, with no baseline rows to show.
func TestASteadyHighRateRaisesThroughTheBand(t *testing.T) {
	d := newFrequency()
	counts := make([]int, 80)
	for i := range counts {
		counts[i] = 5
	}
	got := d.Observe(minuteCounts("c1", entropyStart, counts), time.Time{})
	if len(got) != 1 {
		t.Fatalf("one busy-since-boot client raised %d candidates, want 1", len(got))
	}
	c := got[0]
	if c.Severity != "medium" || c.Confidence != "medium" {
		t.Fatalf("candidate %+v reads %s/%s, want medium/medium", c, c.Severity, c.Confidence)
	}
	e := evidenceOf(c)
	if len(e) != 3 {
		t.Fatalf("evidence %+v has %d rows, want the recent rate, active minutes and the band", c.Evidence, len(e))
	}
	if e["sustained_queries_per_minute"].Value != 5 || e["sustained_queries_per_minute"].Threshold != 3 {
		t.Errorf("sustained row %+v", e["sustained_queries_per_minute"])
	}
	if e["baseline_median_queries_per_minute"].Value != 0 {
		t.Errorf("a band-only finding carried baseline rows: %+v", e["baseline_median_queries_per_minute"])
	}
}

// TestWarmUpStaysQuiet pins the day-one rule: a client whose observed history is shorter
// than the ring raises nothing, however high it goes.
func TestWarmUpStaysQuiet(t *testing.T) {
	d := newFrequency()
	counts := make([]int, 60)
	for i := 50; i < 60; i++ {
		counts[i] = 4
	}
	if got := d.Observe(minuteCounts("c1", entropyStart, counts), time.Time{}); len(got) != 0 {
		t.Fatalf("a client with fifty minutes of history raised %d candidates, want 0", len(got))
	}
}

// TestASilentBaselineChangeIsLowConfidence covers the quiet client that starts talking:
// the change crosses with a baseline of nothing, and the confidence says so.
func TestASilentBaselineChangeIsLowConfidence(t *testing.T) {
	d := newFrequency()
	counts := make([]int, 80)
	counts[0] = 1
	for i := 60; i < 80; i++ {
		counts[i] = 3
	}
	got := d.Observe(minuteCounts("c1", entropyStart, counts), time.Time{})
	if len(got) != 1 {
		t.Fatalf("a silent client that went busy raised %d candidates, want 1", len(got))
	}
	if c := got[0]; c.Severity != "medium" || c.Confidence != "low" {
		t.Fatalf("candidate reads %s/%s, want medium/low: a rate that starts is not yet a change", c.Severity, c.Confidence)
	}
}

// TestAClientThatNapsAndWakesReadsChangedOnce pins the idle-period behavior: a client
// browsing above the floor but below the sustained band goes quiet past its whole history
// and comes back at the same ordinary rate. It reads as changed — once, at low severity on
// a silent baseline — and stays one finding while the rate holds, until the window slides
// and the resumed browsing becomes its own baseline again. A laptop waking from sleep is
// the ordinary shape of this, which is why it is defined rather than left to emerge.
func TestAClientThatNapsAndWakesReadsChangedOnce(t *testing.T) {
	d := newFrequency()
	counts := concat(
		alternating(60, 3, 2), // an hour of ordinary browsing: 2.5 a minute on average
		make([]int, 120),      // two hours quiet: longer than the ring, so the nap empties it
		alternating(80, 3, 2), // the same browsing, resumed at the same rate
	)
	got := d.Observe(minuteCounts("c1", entropyStart, counts), time.Time{})
	if len(got) != 1 {
		t.Fatalf("a client that napped and woke raised %d candidates, want 1", len(got))
	}
	c := got[0]
	if c.Severity != "low" || c.Confidence != "low" {
		t.Fatalf("candidate reads %s/%s, want low/low: an ordinary rate resumed on a silent baseline", c.Severity, c.Confidence)
	}
	e := evidenceOf(c)
	if e["baseline_median_queries_per_minute"].Value != 0 {
		t.Errorf("baseline %+v: the minutes before the resume are the nap", e["baseline_median_queries_per_minute"])
	}
}

// TestABurstNeitherRaisesNorHidesTheChangeAfterIt pins both halves of the design's
// burst rule: forty queries inside one minute do not read as a rate, and sitting in the
// baseline afterwards does not mask the real change that follows.
func TestABurstNeitherRaisesNorHidesTheChangeAfterIt(t *testing.T) {
	d := newFrequency()
	quiet := make([]int, 70)
	for i := range quiet {
		quiet[i] = 1
	}
	burst := []int{40, 1, 1, 1, 1, 1}
	if got := d.Observe(minuteCounts("c1", entropyStart, concat(quiet, burst)), time.Time{}); len(got) != 0 {
		t.Fatalf("a one-minute burst raised %d candidates, want 0", len(got))
	}
	d = newFrequency()
	change := make([]int, 10)
	for i := range change {
		change[i] = 4
	}
	got := d.Observe(minuteCounts("c1", entropyStart, concat(quiet, burst, change)), time.Time{})
	if len(got) != 1 {
		t.Fatalf("after a burst, a real change raised %d candidates, want 1", len(got))
	}
	if e := evidenceOf(got[0])["baseline_median_queries_per_minute"]; e.Value != 1 {
		t.Errorf("baseline median after a burst is %v, want the median to have ignored it", e.Value)
	}
}

// TestRefusedQueriesDoNotCount pins the shared rule: policy already answered them.
func TestRefusedQueriesDoNotCount(t *testing.T) {
	d := newFrequency()
	recs := minuteCounts("c1", entropyStart, make([]int, 80))
	for i := range recs {
		recs[i].Action = "refuse"
	}
	if got := d.Observe(recs, time.Time{}); len(got) != 0 {
		t.Fatalf("refused queries raised %d candidates, want 0", len(got))
	}
	if s := d.Structures()[0]; s.Len != 0 {
		t.Fatalf("refused queries built state for %d clients, want 0", s.Len)
	}
}

// TestUnboundQueriesDoNotCount pins the record contract: a query with no client binding
// is not one giant client.
func TestUnboundQueriesDoNotCount(t *testing.T) {
	d := newFrequency()
	recs := minuteCounts("", entropyStart, make([]int, 80))
	if got := d.Observe(recs, time.Time{}); len(got) != 0 {
		t.Fatalf("unbound queries raised %d candidates, want 0", len(got))
	}
}

// TestFrequencyStateIsBoundedAndReported pins the state contract: the cap, the length
// and the eviction the status read shows.
func TestFrequencyStateIsBoundedAndReported(t *testing.T) {
	d := NewFrequency(StateFactory{MaxClients: 2, MaxDomains: 2}, DefaultFrequencyConfig())
	base := make([]int, 80)
	for i := range base {
		base[i] = 5
	}
	d.Observe(minuteCounts("c1", entropyStart, base), time.Time{})
	d.Observe(minuteCounts("c2", entropyStart, base), time.Time{})
	d.Observe(minuteCounts("c3", entropyStart, base), time.Time{})
	s := d.Structures()[0]
	if s.Name != "client_rates" || s.Cap != 2 || s.Len != 2 || s.Evictions != 1 {
		t.Fatalf("structure %+v does not report the capped ring map", s)
	}
}

func TestFrequencyValidate(t *testing.T) {
	def := DefaultFrequencyConfig()
	if err := def.Validate(); err != nil {
		t.Fatalf("the shipped thresholds do not validate: %v", err)
	}
	for name, patch := range map[string]func(*FrequencyConfig){
		"window too short":     func(c *FrequencyConfig) { c.Window = 30 * time.Second },
		"window not whole":     func(c *FrequencyConfig) { c.Window = 90 * time.Second },
		"window too long":      func(c *FrequencyConfig) { c.Window = 61 * time.Minute },
		"history too short":    func(c *FrequencyConfig) { c.History = 0 },
		"history not whole":    func(c *FrequencyConfig) { c.History = 90 * time.Second },
		"history too long":     func(c *FrequencyConfig) { c.History = 361 * time.Minute },
		"floor not positive":   func(c *FrequencyConfig) { c.FloorRate = 0 },
		"band below the floor": func(c *FrequencyConfig) { c.SustainedRate = 2.4 },
		"ratio under one":      func(c *FrequencyConfig) { c.MinRatio = 0.5 },
		"mad negative":         func(c *FrequencyConfig) { c.MinMadMultiples = -1 },
		"active minutes zero":  func(c *FrequencyConfig) { c.MinActiveMinutes = 0 },
		"active over window":   func(c *FrequencyConfig) { c.MinActiveMinutes = 11 },
	} {
		c := def
		patch(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
}

// BenchmarkFrequencyPerRecord offers the queries of 1000 clients that ask five times a minute
// without a pause: every minute of every client is measured, and none is quiet.
func BenchmarkFrequencyPerRecord(b *testing.B) {
	d := NewFrequency(StateFactory{MaxClients: 4096, MaxDomains: 16384}, DefaultFrequencyConfig())
	r := Record{ClientTag: "staff", Name: "www.example.", QType: 1, Action: "allow"}
	b.ReportAllocs()
	for i := range b.N {
		r.At, r.ClientID = entropyStart.Add(time.Duration(i/1000)*12*time.Second), strconv.Itoa(i%1000)
		d.Observe([]Record{r}, r.At)
	}
}
