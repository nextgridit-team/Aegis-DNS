package eval

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/test/detection/corpus"
)

// learner stands for a detector with a learning period. It names a client that asks often for a
// domain nobody asked for while it was learning. It is no proposal for one.
type learner struct {
	learn time.Duration
	began time.Time
	known map[string]bool
	asked map[[2]string]int
}

func (l *learner) Describe() detection.Descriptor {
	return detection.Descriptor{Name: "fixture.learner", Version: "1", Window: l.learn}
}

func (l *learner) Structures() []detection.Structure { return nil }

func (l *learner) Observe(batch []detection.Record, _ time.Time) []detection.Candidate {
	var out []detection.Candidate
	for _, r := range batch {
		if l.began.IsZero() {
			l.began = r.At
		}
		labels := strings.Split(strings.TrimSuffix(r.Name, "."), ".")
		domain := strings.Join(labels[max(len(labels)-2, 0):], ".")
		if r.At.Sub(l.began) < l.learn {
			l.known[domain] = true
			continue
		}
		if l.known[domain] {
			continue
		}
		key := [2]string{r.ClientID, domain}
		if l.asked[key]++; l.asked[key] == 12 {
			out = append(out, detection.Candidate{ClientID: r.ClientID, Domain: domain})
		}
	}
	return out
}

// TestTheHistorySplitOutlastsALearningPeriod pins what the split is for: a detector that learns
// for ten days or two weeks can raise there, and nowhere else. It names look-alikes as well:
// telling those apart is the work of a real detector.
func TestTheHistorySplitOutlastsALearningPeriod(t *testing.T) {
	for _, learn := range []time.Duration{10 * 24 * time.Hour, 14 * 24 * time.Hour} {
		rows := RunAll(corpus.Generate(7), func() []detection.Detector {
			return []detection.Detector{&learner{learn: learn, known: map[string]bool{}, asked: map[[2]string]int{}}}
		}, 500)
		for _, s := range rows {
			if s.Split != string(corpus.History) {
				if s.Candidates != 0 {
					t.Errorf("learning for %s raised %d candidates on %s", learn, s.Candidates, s.Split)
				}
				continue
			}
			named := map[string]int{}
			for _, b := range s.Behaviours {
				if b.Named > 0 {
					named[b.Name] = b.Named
				}
			}
			want := map[string]int{
				"history-new-beacon": 1, "history-new-at-night": 1, "history-server-new": 1,
				"history-new-by-day": 1, "history-appliance-new": 1, "history-till-new": 1,
				"history-team-tool": 3, "history-vendor-moved": 1, "history-server-upgrade": 1,
				"history-server-rotation": 1, "history-camera-loader": 1, "history-server-shadow": 1,
				"history-server-agent": 1, "history-server-backup": 1, "history-server-timer": 1,
				"history-camera-replaced": 1, "history-walk-office": 1,
				"history-rate-beside": 1, "history-rate-above": 1, "history-rate-nights": 1,
				"history-rate-after": 1,
			}
			if !reflect.DeepEqual(named, want) {
				t.Errorf("learning for %s named %v, want %v", learn, named, want)
			}
		}
	}
}

// passes records the first and last record time of every pass.
type passes struct {
	fixtureDetector
	spans [][2]time.Time
}

func (p *passes) Observe(batch []detection.Record, now time.Time) []detection.Candidate {
	p.spans = append(p.spans, [2]time.Time{batch[0].At, now})
	return nil
}

// TestAPassDoesNotSpanANight pins that a sparse split is fed in passes of an hour at most, and
// that every record still arrives.
func TestAPassDoesNotSpanANight(t *testing.T) {
	c := corpus.Generate(7)
	p := &passes{}
	seen := 0
	p.judge = func(detection.Record) bool { return false }
	feed(p, c.Records(corpus.History), 500, nil, nil)
	for _, s := range p.spans {
		if s[1].Sub(s[0]) > time.Hour {
			t.Fatalf("a pass covers %s to %s", s[0], s[1])
		}
	}
	count := &fixtureDetector{judge: func(detection.Record) bool { seen++; return false }}
	feed(count, c.Records(corpus.History), 500, nil, nil)
	if want := len(c.Records(corpus.History)); seen != want {
		t.Fatalf("the passes held %d records, want %d", seen, want)
	}
}

// TestNewDestinationsAreFound is the regression floor for the new-destination detector, on the
// clearest attacks and the plainest ordinary clients.
//
// The last group of attacks looks like a machine's new service in one way each. An exception for
// such services would lose at least one of them.
func TestNewDestinationsAreFound(t *testing.T) {
	likeAService := []string{
		"history-server-rotation", "history-camera-loader", "history-server-shadow",
		"history-server-timer", "history-camera-replaced",
	}
	for _, s := range RunSeeds(7, 5, Detectors, 500) {
		if s.Detector != "destination.new_for_client" {
			continue
		}
		for _, b := range s.Behaviours {
			switch {
			case b.Name == "history-server-new" && b.Named != b.Clients:
				t.Errorf("named %d of %d servers with a new destination", b.Named, b.Clients)
			case (b.Name == "history-burst-weekend" || b.Name == "history-burst-server") && b.Named != b.Clients:
				t.Errorf("named %d of %d machines with many new domains at once", b.Named, b.Clients)
			case slices.Contains(likeAService, b.Name) && b.Named != b.Clients:
				t.Errorf("%s: named %d of %d machines with a program that calls home", b.Name, b.Named, b.Clients)
			case b.Name == "history-research" && b.Named != 0:
				t.Errorf("named %d of %d people who read on many new sites", b.Named, b.Clients)
			case b.Name == "history-office" && b.Named != 0:
				t.Errorf("named %d of %d ordinary office machines", b.Named, b.Clients)
			}
		}
	}
}

// TestARoutineRateBecomesUsual pins on which days the frequency detector names a client with a
// job that comes back, and that a busy program beside such a job is named on its own day.
func TestARoutineRateBecomesUsual(t *testing.T) {
	d := detection.NewFrequency(detection.StateFactory{MaxClients: 1000, MaxDomains: 10000}, detection.DefaultFrequencyConfig())
	days := namedDays(d)
	want := map[string][]int{
		"history-job-nightly": {1, 2, 3}, "history-job-alternate": {1, 3, 5}, "history-job-grows": {1, 2, 3},
		"history-job-long":    {1, 4, 7, 10, 13, 16}, // too seldom to become usual
		"history-rate-beside": {1, 2, 3, 16}, "history-rate-above": {1, 2, 3, 16}, "history-rate-after": {1, 2, 3, 16},
		"history-rate-nights": {15, 16, 17}, "history-night-rate": {16}, "history-monday-rush": {8},
	}
	for name, on := range want {
		if !slices.Equal(days[name], on) {
			t.Errorf("%s named on days %v, want %v", name, days[name], on)
		}
	}
}

// TestARoutineSweepIsReportedOnce pins on which days the breadth detector names a client that
// sweeps the same hosts every night, and one that also walks others on the sixteenth day.
func TestARoutineSweepIsReportedOnce(t *testing.T) {
	d := detection.NewBreadth(detection.StateFactory{MaxClients: 1000, MaxDomains: 10000}, detection.DefaultBreadthConfig())
	days := namedDays(d)
	want := map[string][]int{
		"history-inventory": {1}, "history-inventory-large": {1}, "history-inventory-grows": {1},
		"history-audit-weekly": {1}, "history-inventory-parts": {1, 2, 3},
		"history-walk-inventory": {1, 16}, "history-walk-within": {1, 16}, "history-walk-office": {16},
	}
	if !reflect.DeepEqual(days, want) {
		t.Errorf("named on days %v, want %v", days, want)
	}
}

// namedDays returns the days of the history split on which a detector names each behaviour.
func namedDays(d detection.Detector) map[string][]int {
	c := corpus.Generate(7)
	behaviour, days := map[string]string{}, map[string][]int{}
	for _, cl := range c.Split(corpus.History) {
		behaviour[cl.ID] = cl.Behaviour
	}
	recs := c.Records(corpus.History)
	first := recs[0].At.Truncate(24 * time.Hour)
	for i := range recs {
		for _, found := range d.Observe(recs[i:i+1], recs[i].At) {
			name, day := behaviour[found.ClientID], 1+int(recs[i].At.Sub(first)/(24*time.Hour))
			if !slices.Contains(days[name], day) {
				days[name] = append(days[name], day)
			}
		}
	}
	return days
}
