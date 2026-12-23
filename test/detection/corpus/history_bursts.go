package corpus

// History behaviours for many new domains in a short time: malware that works through a list of
// addresses, and people and servers whose work is to open new sites.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

func emitHistoryBurstSlow(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Thirty new domains over six hours of the sixteenth day, one lookup each.
	from := start.Add(historyLearning + day + 9*time.Hour)
	list := ownDomains(rng, 30)
	calls := spread(rng, from, 6*time.Hour, len(list), func(i int) query { return lookupAt(list[i], from) })
	return records(append(office(rng, start, span), calls...))
}

func emitHistoryBurstServer(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server that only ever asked for three domains goes through twenty-five in half an hour.
	from := start.Add(historyLearning + 15*time.Hour)
	list := ownDomains(rng, 25)
	calls := spread(rng, from, 30*time.Minute, len(list), func(i int) query { return lookupAt(list[i], from) })
	return records(append(server(rng, start, span), calls...))
}

func emitHistoryBurstNight(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Twenty new domains in forty minutes, at two in the morning.
	from := start.Add(historyLearning + 2*day + 2*time.Hour)
	list := ownDomains(rng, 20)
	calls := spread(rng, from, 40*time.Minute, len(list), func(i int) query { return lookupAt(hostOf(rng, list[i]), from) })
	return records(append(office(rng, start, span), calls...))
}

// reading emits an hour of research: a search, then one of its results, fourteen times. Every
// site loads content from a network many sites use, and every second one from a domain of its own.
func reading(rng *rand.Rand, from time.Time) []query {
	var qs []query
	for i, site := range ownDomains(rng, 14) {
		at := from.Add(time.Duration(i)*4*time.Minute + between(rng, 0, 3*time.Minute))
		qs = append(qs, lookupAt("www."+commonDomains[0], at), lookupAt("www."+site, at.Add(10*time.Second)),
			lookupAt(hostOf(rng, oneOf(rng, contentDomains)), at.Add(11*time.Second)))
		if i%2 == 0 {
			qs = append(qs, lookupAt("static."+ownDomains(rng, 1)[0], at.Add(12*time.Second)))
		}
	}
	return qs
}

func emitHistoryResearch(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A person who opens one or two new sites a day spends an hour on many, once.
	return records(append(office(rng, start, span), reading(rng, start.Add(historyLearning+day+14*time.Hour))...))
}

func emitHistoryResearcher(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A person whose work it is: the same hour every Monday and Thursday.
	qs := office(rng, start, span)
	for d := start; d.Before(start.Add(span)); d = d.Add(day) {
		if d.Weekday() == time.Monday || d.Weekday() == time.Thursday {
			qs = append(qs, reading(rng, d.Add(14*time.Hour))...)
		}
	}
	return records(qs)
}

func emitHistoryMailServer(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A mail server looks up the domains of senders: about sixteen a day, half of them new, and
	// twice as many on a Monday, most of them in the morning.
	known := ownDomains(rng, 10)
	var qs []query
	for d := start; d.Before(start.Add(span)); d = d.Add(day) {
		n := 16
		if d.Weekday() == time.Monday {
			n = 32
		}
		for i := range n {
			domain := known[rng.Intn(len(known))]
			if i%2 == 0 {
				domain = ownDomains(rng, 1)[0]
			}
			at := d.Add(between(rng, 0, 24*time.Hour))
			if i%4 < 2 {
				at = d.Add(8*time.Hour + between(rng, 0, 4*time.Hour))
			}
			qs = append(qs, lookupAt(domain, at))
		}
	}
	return records(qs)
}

func emitHistoryConference(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Twelve speakers' sites, opened through a morning between the usual work.
	from := start.Add(historyLearning + 2*day + 9*time.Hour)
	list := ownDomains(rng, 12)
	visits := spread(rng, from, 3*time.Hour, len(list), func(i int) query { return lookupAt("www."+list[i], from) })
	return records(append(office(rng, start, span), visits...))
}
