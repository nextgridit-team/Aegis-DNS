package corpus

// History behaviours for a machine whose new service has several domains, alone and with a
// program that calls home beside it.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// suite asks for the domains of one service. All begin within a time, and each then goes on at
// its own pace, once in one to two hours.
func suite(rng *rand.Rand, from, to time.Time, within time.Duration, n int) []query {
	var qs []query
	for _, domain := range ownDomains(rng, n) {
		qs = append(qs, repeat(from.Add(between(rng, 0, within)), to, "app."+domain, func() time.Duration {
			return between(rng, time.Hour, 2*time.Hour)
		})...)
	}
	return qs
}

// homeCalls is a program that calls one new domain about every fifty minutes.
func homeCalls(rng *rand.Rand, from, to time.Time) []query {
	return repeat(from, to, ownDomains(rng, 1)[0], func() time.Duration { return between(rng, 40*time.Minute, 60*time.Minute) })
}

func emitHistoryServerSuite(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server begins to use a service of six domains, all from the same ten minutes on.
	from := start.Add(historyLearning + 9*time.Hour)
	return records(append(server(rng, start, span), suite(rng, from, start.Add(span), 10*time.Minute, 6)...))
}

func emitHistoryServerTwoServices(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Two services of three domains each, the second one five hours after the first.
	from, end := start.Add(historyLearning+8*time.Hour), start.Add(span)
	qs := append(server(rng, start, span), suite(rng, from, end, 5*time.Minute, 3)...)
	return records(append(qs, suite(rng, from.Add(5*time.Hour), end, 5*time.Minute, 3)...))
}

func emitHistoryServerBeside(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server begins to use a service of four domains. Forty minutes later a program on it
	// begins to call home.
	from, end := start.Add(historyLearning+10*time.Hour), start.Add(span)
	qs := append(server(rng, start, span), suite(rng, from, end, 5*time.Minute, 4)...)
	return records(append(qs, homeCalls(rng, from.Add(40*time.Minute), end)...))
}

func emitHistoryServerWithin(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The same, but the program begins four minutes after the service.
	from, end := start.Add(historyLearning+10*time.Hour), start.Add(span)
	qs := append(server(rng, start, span), suite(rng, from, end, 3*time.Minute, 4)...)
	return records(append(qs, homeCalls(rng, from.Add(4*time.Minute), end)...))
}

func emitHistoryCameraPair(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a camera calls two domains, both about once an hour and a half.
	from, end := start.Add(historyLearning+day+between(rng, 0, 12*time.Hour)), start.Add(span)
	qs := camera(rng, start, span)
	for range 2 {
		qs = append(qs, repeat(from.Add(between(rng, 0, 2*time.Minute)), end, ownDomains(rng, 1)[0], func() time.Duration {
			return between(rng, 80*time.Minute, 100*time.Minute)
		})...)
	}
	return records(qs)
}
