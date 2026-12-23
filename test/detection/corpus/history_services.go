package corpus

// History behaviours for a machine that takes up a new service and keeps to it: a program that
// calls home, and the services an administrator or a maker brings in.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

func emitHistoryServerRotation(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a server has four addresses and calls them in turn, one about every twenty
	// minutes, from the fifteenth day on.
	homes := ownDomains(rng, 4)
	calls := repeat(start.Add(historyLearning+between(rng, 0, 20*time.Hour)), start.Add(span), "", func() time.Duration {
		return between(rng, 15*time.Minute, 25*time.Minute)
	})
	for i := range calls {
		calls[i].name = homes[i%len(homes)]
	}
	return records(append(server(rng, start, span), calls...))
}

func emitHistoryCameraLoader(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a camera loads its parts from five domains in ten minutes, then calls one of
	// them about every hour.
	from := start.Add(historyLearning + day + between(rng, 0, 12*time.Hour))
	homes := ownDomains(rng, 5)
	qs := append(camera(rng, start, span), oneAfterAnother(rng, homes, from, 10*time.Minute)...)
	return records(append(qs, repeat(from.Add(time.Hour), start.Add(span), homes[2], func() time.Duration {
		return between(rng, 50*time.Minute, 70*time.Minute)
	})...))
}

func emitHistoryServerShadow(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a server calls home within seconds of the server's own lookups, and at no
	// other time.
	from, home := start.Add(historyLearning+6*time.Hour), ownDomains(rng, 1)[0]
	qs := server(rng, start, span)
	for _, q := range qs {
		if !q.at.Before(from) {
			qs = append(qs, lookupAt("api."+home, q.at.Add(between(rng, time.Second, 20*time.Second))))
		}
	}
	return records(qs)
}

func emitHistoryServerAgent(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A monitoring agent is installed on a server. It reports to one domain every hour.
	from := start.Add(historyLearning + 11*time.Hour)
	return records(append(server(rng, start, span), repeat(from, start.Add(span), "in."+ownDomains(rng, 1)[0], func() time.Duration {
		return between(rng, 59*time.Minute, 61*time.Minute)
	})...))
}

func emitHistoryCameraMoved(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The maker of a camera moves its two names to another domain on the sixteenth day. The
	// camera's schedule goes on, and nothing asks for the old names again.
	moved, next := start.Add(historyLearning+day+7*time.Hour), ownDomains(rng, 1)[0]
	qs := camera(rng, start, span)
	for i := range qs {
		if !qs[i].at.Before(moved) {
			qs[i].name = []string{"time.", "fw."}[i%2] + next
		}
	}
	return records(qs)
}

func emitHistoryServerBackup(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server begins to copy its data to a new service every night, from one to six: a domain
	// to sign in, one to store and one to report, each about every half an hour.
	service := ownDomains(rng, 3)
	qs := server(rng, start, span)
	for d := start.Add(historyLearning + time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		for _, domain := range service {
			qs = append(qs, repeat(d.Add(between(rng, 0, 5*time.Minute)), d.Add(5*time.Hour), "eu."+domain, func() time.Duration {
				return between(rng, 25*time.Minute, 35*time.Minute)
			})...)
		}
	}
	return records(qs)
}

// oneAfterAnother asks for each of the domains once, at even distances over a time.
func oneAfterAnother(rng *rand.Rand, domains []string, from time.Time, over time.Duration) []query {
	return spread(rng, from, over, len(domains), func(i int) query { return lookupAt(domains[i], from) })
}

func emitHistoryServerTimer(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a server calls home from a timer: every hour, to within a few seconds.
	from, home := start.Add(historyLearning+between(rng, 0, 20*time.Hour)), ownDomains(rng, 1)[0]
	return records(append(server(rng, start, span), repeat(from, start.Add(span), "cdn."+home, func() time.Duration {
		return between(rng, time.Hour-3*time.Second, time.Hour+3*time.Second)
	})...))
}

func emitHistoryCameraReplaced(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a camera ends the maker's software, so that nothing asks for the maker's
	// names again, and calls its own domain about every three hours.
	from := start.Add(historyLearning + between(rng, 0, 20*time.Hour))
	qs := camera(rng, start, from.Sub(start))
	return records(append(qs, repeat(from, start.Add(span), ownDomains(rng, 1)[0], func() time.Duration {
		return between(rng, 160*time.Minute, 200*time.Minute)
	})...))
}
