package corpus

// Challenge behaviours for query frequency: exfiltration that shapes its rate to dodge a
// rate detector, and the ordinary software that comes closest to it. Each of these was
// written from the detector's published thresholds, before it ran: the split's rule is
// that a behaviour is a question, not a tuning target, and what it scores is what it
// scores.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// ordinaryHosts are the plain names a busy client asks for: real words, few of them, so
// the name detectors stay quiet and the rate is the only signal.
var ordinaryHosts = []string{
	"search.example.", "news.example.", "docs.example.", "weather.example.",
	"maps.example.", "shop.example.", "forum.example.", "video.example.",
}

// rateStream emits one client's queries from a per-minute rate. A fractional rate pays
// its remainder forward, so a rate of 2.2 lands two and three queries alternately, and
// the queries inside a minute are spaced evenly so each lands in the minute it pays for.
func rateStream(rng *rand.Rand, start time.Time, minutes int, rate func(minute int) float64) []query {
	var qs []query
	var carry float64
	for i := 0; i < minutes; i++ {
		carry += rate(i)
		n := int(carry)
		carry -= float64(n)
		for k := 0; k < n; k++ {
			qs = append(qs, query{
				name:  ordinaryHosts[rng.Intn(len(ordinaryHosts))],
				qtype: typeA,
				rcode: 0,
				at:    start.Add(time.Duration(i)*time.Minute + time.Minute*time.Duration(k)/time.Duration(n)),
			})
		}
	}
	return qs
}

// steady returns a rate function for a constant queries-per-minute.
func steady(perMinute float64) func(int) float64 {
	return func(int) float64 { return perMinute }
}

func emitFrequencyRamp(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A rate that climbs instead of stepping: each ten-minute window is only a little
	// above the fifty before it, so the change test sees a slope, not a jump, and only
	// the absolute band can name it, and only once the climb is nearly done.
	minutes := int(span / time.Minute)
	return records(rateStream(rng, start, minutes, func(i int) float64 {
		return 0.8 + 2.6*float64(i)/float64(minutes-1)
	}))
}

func emitFrequencyDutyCycle(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Half the minutes busy at double the rate: the ten-minute mean reaches the band,
	// but only five minutes of each ten carry it. A pulse train, not a rate — the guard
	// that keeps a login burst quiet keeps this quiet too, and that is the honest cost.
	minutes := int(span / time.Minute)
	late := minutes - 100
	var qs []query
	qs = append(qs, query{name: ordinaryHosts[0], qtype: typeA, rcode: 0, at: start}) // the client exists from the first minute
	qs = append(qs, rateStream(rng, start.Add(time.Duration(late)*time.Minute), minutes-late, func(i int) float64 {
		if i%2 == 1 {
			return 0
		}
		return 6
	})...)
	return records(qs)
}

func emitFrequencySlowExfil(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Exfiltration slow enough to sit under the floor: it looks like ordinary use by a
	// busy user. The floor is absolute, not relative, so no baseline arithmetic saves it.
	return records(rateStream(rng, start, int(span/time.Minute), steady(2.2)))
}

func emitFrequencyPulse(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Eight minutes on, thirty-two off: long enough to fill most of a window, so the
	// band names it each time it runs. The first pulse falls inside the detector's
	// warm-up and the second inside a baseline of silence.
	minutes := int(span/time.Minute) - 40
	return records(rateStream(rng, start.Add(40*time.Minute), minutes, func(i int) float64 {
		if i%40 >= 8 {
			return 0
		}
		return 4.5
	}))
}

func emitLoginStorm(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A desktop back from lunch: every application asks at once for a hundred seconds,
	// then ordinary browsing resumes. The mean crosses every threshold; the minutes do
	// not, and a burst is wide, not deep.
	qs := rateStream(rng, start, int(span/time.Minute), steady(0.4))
	qs = append(qs, spread(rng, start.Add(100*time.Minute), 100*time.Second, 40, func(int) query {
		return query{name: ordinaryHosts[rng.Intn(len(ordinaryHosts))], qtype: typeA, rcode: 0}
	})...)
	return records(qs)
}

func emitScheduledScan(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A vulnerability scanner on a schedule: six minutes at ten per minute, three
	// times, forty minutes apart, over a quiet background. The detector cannot see the
	// schedule, only the rate, and while it runs the rate is real.
	qs := rateStream(rng, start, int(span/time.Minute), steady(0.3))
	for _, from := range []int{70, 110, 150} {
		qs = append(qs, rateStream(rng, start.Add(time.Duration(from)*time.Minute), 6, steady(10))...)
	}
	return records(qs)
}

func emitSyncClient(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A file-sync client, steady just under the floor for its whole observed life: the
	// closest ordinary neighbour the floor has to hold.
	late := int(span/time.Minute) - 120
	return records(rateStream(rng, start.Add(time.Duration(late)*time.Minute), 120, steady(2.2)))
}
