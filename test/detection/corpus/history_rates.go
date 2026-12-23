package corpus

// History behaviours for query rates: jobs that are busy at the same hours again and again, and
// programs that are busy beside such a job.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// busy asks for one of the names again and again, a number of times a minute, for some time.
func busy(rng *rand.Rand, names []string, from time.Time, over time.Duration, perMinute int) []query {
	return spread(rng, from, over, int(over/time.Minute)*perMinute, func(int) query { return lookupAt(hostOf(rng, oneOf(rng, names)), from) })
}

// nightly is a server with a job that is busy for a quarter of an hour, on every n-th night from
// the first on. It starts up to forty minutes after two.
func nightly(rng *rand.Rand, start time.Time, span time.Duration, n int, perMinute func(night int) int) []query {
	names, qs := ownDomains(rng, 4), server(rng, start, span)
	for night := 0; night < int(span/day); night += n {
		from := start.Add(time.Duration(night)*day + 2*time.Hour + between(rng, 0, 40*time.Minute))
		qs = append(qs, busy(rng, names, from, 15*time.Minute, perMinute(night))...)
	}
	return qs
}

func five(int) int { return 5 }

func emitHistoryJobNightly(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The same job every night.
	return records(nightly(rng, start, span, 1, five))
}

func emitHistoryJobAlternate(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The same job every other night.
	return records(nightly(rng, start, span, 2, five))
}

func emitHistoryJobGrows(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A job that has more to do from week to week: four lookups a minute at first, then six,
	// then eight.
	return records(nightly(rng, start, span, 1, func(night int) int { return 4 + 2*(night/7) }))
}

func emitHistoryWorkdayRush(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A person whose tools are busy for a quarter of an hour each working day at about nine.
	own := ownDomains(rng, 8)
	qs := officeDays(rng, own, start, start.Add(span))
	for d := start; d.Before(start.Add(span)); d = d.Add(day) {
		if d.Weekday() != time.Saturday && d.Weekday() != time.Sunday {
			qs = append(qs, busy(rng, own, d.Add(8*time.Hour+30*time.Minute+between(rng, 0, time.Hour)), 15*time.Minute, 4)...)
		}
	}
	return records(qs)
}

func emitHistoryRateBeside(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server with a nightly job is as busy once more on the afternoon of the sixteenth day.
	from := start.Add(historyLearning + day + 14*time.Hour)
	return records(append(nightly(rng, start, span, 1, five), busy(rng, ownDomains(rng, 1), from, 15*time.Minute, 5)...))
}

func emitHistoryRateAbove(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// In the hour of the job, on the sixteenth night, a program adds twenty lookups a minute.
	from := start.Add(historyLearning + day + 2*time.Hour + 10*time.Minute)
	return records(append(nightly(rng, start, span, 1, five), busy(rng, ownDomains(rng, 1), from, 15*time.Minute, 20)...))
}

func emitHistoryRateNights(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A person's machine is busy at three in the morning from the fifteenth night on.
	own := ownDomains(rng, 8)
	qs, home := officeDays(rng, own, start, start.Add(span)), ownDomains(rng, 1)
	for d := start.Add(historyLearning + 3*time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, busy(rng, home, d, 20*time.Minute, 5)...)
	}
	return records(qs)
}

// The behaviours below were added after the rule for usual hours was settled, before it was scored
// on them.

func emitHistoryJobLong(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server copies its data for forty minutes every third night.
	names, qs := ownDomains(rng, 4), server(rng, start, span)
	for night := 0; night < int(span/day); night += 3 {
		from := start.Add(time.Duration(night)*day + 22*time.Hour + between(rng, 0, 30*time.Minute))
		qs = append(qs, busy(rng, names, from, 40*time.Minute, 4)...)
	}
	return records(qs)
}

func emitHistoryRateAfter(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server with a nightly job is as busy once more three hours after it, on the sixteenth night.
	from := start.Add(historyLearning + day + 5*time.Hour + 30*time.Minute)
	return records(append(nightly(rng, start, span, 1, five), busy(rng, ownDomains(rng, 1), from, 15*time.Minute, 5)...))
}
