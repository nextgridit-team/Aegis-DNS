package corpus

// History behaviours for new destinations: a client that takes up a domain nobody used before,
// for a bad reason or an ordinary one.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

func emitHistoryNewByDay(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Infected on the fifteenth day, but careful: it calls only between nine and five, when
	// the person works too.
	qs := office(rng, start, span)
	name := "cdn." + ownDomains(rng, 1)[0]
	for d := start.Add(historyLearning + 9*time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, repeat(d.Add(between(rng, 0, time.Hour)), d.Add(8*time.Hour), name, func() time.Duration {
			return between(rng, 25*time.Minute, 55*time.Minute)
		})...)
	}
	return records(qs)
}

func emitHistoryApplianceNew(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A camera that asks for its maker's two names every four hours. From the sixteenth day on
	// it also asks for another domain, about every hour and a half.
	maker := ownDomains(rng, 1)[0]
	qs := repeat(start.Add(between(rng, 0, time.Hour)), start.Add(span), "", func() time.Duration {
		return between(rng, 230*time.Minute, 250*time.Minute)
	})
	for i := range qs {
		qs[i].name = []string{"time.", "fw."}[i%2] + maker
	}
	from := start.Add(historyLearning + day + between(rng, 0, 12*time.Hour))
	return records(append(qs, repeat(from, start.Add(span), ownDomains(rng, 1)[0], func() time.Duration {
		return between(rng, 80*time.Minute, 100*time.Minute)
	})...))
}

func emitHistoryLateNight(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// One night of work, from seven to one: the person's usual domains, and two new sites
	// opened now and then through the night.
	own := ownDomains(rng, 8)
	from := start.Add(historyLearning + day + 19*time.Hour)
	fresh := ownDomains(rng, 2)
	night := spread(rng, from, 6*time.Hour, 24, func(i int) query {
		if i%4 == 3 {
			return lookupAt(hostOf(rng, fresh[i/4%2]), from)
		}
		return lookupAt(hostOf(rng, oneOf(rng, own)), from)
	})
	return records(append(officeDays(rng, own, start, start.Add(span)), night...))
}

func emitHistoryServerUpgrade(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server is upgraded from a package mirror it never used, on the fifteenth day and once
	// more on the seventeenth.
	mirror := ownDomains(rng, 1)[0]
	qs := server(rng, start, span)
	for _, d := range []time.Duration{historyLearning, historyLearning + 2*day} {
		run := start.Add(d + 10*time.Hour + between(rng, 0, 2*time.Hour))
		qs = append(qs, spread(rng, run, 20*time.Minute, 20, func(int) query { return lookupAt(hostOf(rng, mirror), run) })...)
	}
	return records(qs)
}

func emitHistoryTimeZone(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A traveller. From the fifteenth day the working day is eight hours later, and a site for
	// the trip is opened four times a day.
	own := ownDomains(rng, 8)
	away := start.Add(historyLearning)
	qs := officeDays(rng, own, away, start.Add(span-day))
	trip := ownDomains(rng, 1)[0]
	for d := away; d.Before(start.Add(span - day)); d = d.Add(day) {
		qs = append(qs, spread(rng, d.Add(9*time.Hour), 8*time.Hour, 4, func(int) query { return lookupAt(hostOf(rng, trip), d) })...)
	}
	for i := range qs {
		qs[i].at = qs[i].at.Add(8 * time.Hour)
	}
	return records(append(officeDays(rng, own, start, away), qs...))
}

func emitHistoryTillNew(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A shop's till: its maker's two names, once each during opening hours, every day. From the
	// evening of the fifteenth day it asks for a new domain about every fifty minutes, from
	// eight in the evening to six in the morning, two nights long.
	maker := ownDomains(rng, 1)[0]
	var qs []query
	for d := start; d.Before(start.Add(span)); d = d.Add(day) {
		for _, host := range []string{"till.", "stock."} {
			qs = append(qs, lookupAt(host+maker, d.Add(8*time.Hour+between(rng, 0, 10*time.Hour))))
		}
	}
	name := "cdn." + ownDomains(rng, 1)[0]
	for night := range 2 {
		from := start.Add(historyLearning + time.Duration(night)*day + 20*time.Hour)
		qs = append(qs, repeat(from, from.Add(10*time.Hour), name, func() time.Duration { return between(rng, 40*time.Minute, 60*time.Minute) })...)
	}
	return records(qs)
}

func emitHistoryTabletHoliday(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A tablet used between seven and ten in the evening, three lookups a day. On the sixteenth
	// day, a holiday, it is used from eight to one: a new game and the usual sites.
	own := ownDomains(rng, 4)
	game := ownDomains(rng, 1)[0]
	var qs []query
	for d := start; d.Before(start.Add(span)); d = d.Add(day) {
		for range 3 {
			qs = append(qs, lookupAt(hostOf(rng, oneOf(rng, own)), d.Add(19*time.Hour+between(rng, 0, 3*time.Hour))))
		}
	}
	morning := start.Add(historyLearning + day + 8*time.Hour)
	return records(append(qs, spread(rng, morning, 5*time.Hour, 15, func(i int) query {
		if i%2 == 0 {
			return lookupAt(hostOf(rng, game), morning)
		}
		return lookupAt(hostOf(rng, oneOf(rng, own)), morning)
	})...))
}
