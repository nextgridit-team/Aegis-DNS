package corpus

// Challenge behaviours for regular timing: malware that calls home on a schedule, and the
// software, caches and people that ask for a name again and again.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// repeat emits one query per interval from start to end. next returns the time to the
// following query.
func repeat(start, end time.Time, name string, next func() time.Duration) []query {
	var qs []query
	for t := start; t.Before(end); t = t.Add(next()) {
		qs = append(qs, query{name: name, qtype: typeA, at: t})
	}
	return qs
}

// between draws a duration uniformly from [low, high).
func between(rng *rand.Rand, low, high time.Duration) time.Duration {
	return low + time.Duration(rng.Int63n(int64(high-low)))
}

func emitBeaconJitter(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Every four minutes, a quarter early or late, beside ordinary browsing.
	qs := repeat(start, start.Add(span), "api."+label(rng, 7)+".example.", func() time.Duration {
		return between(rng, 3*time.Minute, 5*time.Minute)
	})
	return append(records(qs), emitBrowsing(rng, start, span)...)
}

func emitBeaconHalfRandom(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A four-minute sleep cut by up to half every time.
	return records(repeat(start, start.Add(span), label(rng, 9)+".test.", func() time.Duration {
		return between(rng, 2*time.Minute, 4*time.Minute)
	}))
}

func emitBeaconMissedBeats(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Begins an hour in; the schedule is exact but one beat in seven never reaches the
	// resolver.
	qs := repeat(start.Add(time.Hour+between(rng, 0, time.Minute)), start.Add(span), "sync."+label(rng, 6)+".test.", func() time.Duration {
		beats := 1
		for rng.Intn(7) == 0 {
			beats++
		}
		return time.Duration(beats) * between(rng, 148*time.Second, 152*time.Second)
	})
	return records(qs)
}

func emitBeaconRotating(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A two-minute schedule spread at random over five names: no one name is regular.
	names := make([]string, 5)
	for i := range names {
		names[i] = label(rng, 8) + ".example."
	}
	qs := repeat(start, start.Add(span), "", func() time.Duration { return 2 * time.Minute })
	for i := range qs {
		qs[i].name = names[rng.Intn(len(names))]
	}
	return records(qs)
}

func emitOpenPage(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A page left open on a site only this client uses. It is always busy, so each of its
	// names is asked again just after the five-minute record expires.
	site := label(rng, 6) + "-forum.example."
	var qs []query
	for _, host := range []string{"www.", "static.", "live."} {
		qs = append(qs, repeat(start.Add(between(rng, 0, 20*time.Second)), start.Add(span), host+site, func() time.Duration {
			return 5*time.Minute + time.Duration(rng.ExpFloat64()*float64(8*time.Second))
		})...)
	}
	return records(qs)
}

func emitMailPolling(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A mail client checking mail and calendar every five minutes at a provider only this
	// client uses.
	provider := label(rng, 6) + "-mail.example."
	var qs []query
	for _, host := range []string{"imap.", "calendar."} {
		qs = append(qs, repeat(start.Add(between(rng, 0, time.Minute)), start.Add(span), host+provider, func() time.Duration {
			return between(rng, 298*time.Second, 306*time.Second)
		})...)
	}
	return records(qs)
}

func emitTimeSync(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Time synchronization against the servers every machine of this kind uses.
	return records(repeat(start.Add(between(rng, 0, time.Minute)), start.Add(span), "pool.time-sync.example.", func() time.Duration {
		return between(rng, 255*time.Second, 257*time.Second)
	}))
}

func emitConnectivityCheck(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An operating system asking whether it is online, every two minutes.
	return records(repeat(start.Add(between(rng, 0, time.Minute)), start.Add(span), "connectivity.os-vendor.example.", func() time.Duration {
		return between(rng, 119*time.Second, 121*time.Second)
	}))
}

func emitLoneAppliance(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The only device of its make on the network, asking for its one cloud name. By timing
	// alone this is a beacon.
	return records(repeat(start, start.Add(span), "cloud."+label(rng, 6)+"-devices.example.", func() time.Duration {
		return between(rng, 118*time.Second, 122*time.Second)
	}))
}

func emitFrequentVisits(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A person returning to one site all day: many visits, no schedule.
	return records(repeat(start, start.Add(span), "www."+label(rng, 6)+"-news.example.", func() time.Duration {
		return time.Minute + time.Duration(rng.ExpFloat64()*float64(2*time.Minute))
	}))
}

func emitRefusedRetries(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An application retrying a name local policy refuses, on a fixed timer.
	out := records(repeat(start, start.Add(span), "ads."+label(rng, 6)+".test.", func() time.Duration {
		return between(rng, 119*time.Second, 121*time.Second)
	}))
	for i := range out {
		out[i].Action, out[i].Rcode = "nxdomain", rcodeNXDomain
	}
	return out
}
