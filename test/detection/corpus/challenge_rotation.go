package corpus

// Challenge behaviours for one schedule spread over several names: malware that picks a
// control name for each contact, and software and people that move between a few names.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// ownDomains returns n unrelated registered names that only this client asks for.
func ownDomains(rng *rand.Rand, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = syllables(rng, 3) + label(rng, 3) + []string{".example.", ".test."}[i%2]
	}
	return out
}

func emitRotationJitter(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Three names in random order, the interval up to a fifth early or late.
	names := ownDomains(rng, 3)
	qs := repeat(start, start.Add(span), "", func() time.Duration { return between(rng, 260*time.Second, 390*time.Second) })
	for i := range qs {
		qs[i].name = names[rng.Intn(len(names))]
	}
	return records(qs)
}

func emitRotationBrowsing(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Four names taken in turn, exactly on time, on a machine somebody is using.
	names := ownDomains(rng, 4)
	qs := repeat(start.Add(between(rng, 0, time.Minute)), start.Add(span), "", func() time.Duration { return 310 * time.Second })
	for i := range qs {
		qs[i].name = names[i%len(names)]
	}
	return append(records(qs), emitBrowsing(rng, start, span)...)
}

func emitUptimeChecker(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A script checking six unrelated sites in turn. By timing and names this is a rotating
	// beacon.
	names := ownDomains(rng, 6)
	qs := repeat(start, start.Add(span), "", func() time.Duration { return between(rng, 299*time.Second, 301*time.Second) })
	for i := range qs {
		qs[i].name = names[i%len(names)]
	}
	return records(qs)
}

func emitFeedReader(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A feed reader fetching three feeds together every twenty minutes.
	names := ownDomains(rng, 3)
	var qs []query
	for t := start; t.Before(start.Add(span)); t = t.Add(20 * time.Minute) {
		for i, name := range names {
			qs = append(qs, query{name: name, qtype: typeA, at: t.Add(time.Duration(i) * 700 * time.Millisecond)})
		}
	}
	return records(qs)
}

func emitFewSites(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A person moving between three sites nobody else here uses.
	names := ownDomains(rng, 3)
	return records(spread(rng, start, span, 30, func(int) query {
		return query{name: names[rng.Intn(len(names))], qtype: typeA}
	}))
}
