package corpus

// History behaviours for clients that meet many host names under one parent: tools that sweep
// the same hosts again and again, and a walk over names that nobody asked for before.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// inventory returns n different host names of one network, without numbers.
func inventory(rng *rand.Rand, n int) []string {
	sites := []string{"", "-north", "-south", "-east", "-west"}
	parent := "." + label(rng, 6) + "-net.example."
	out := make([]string, n)
	for i, at := range rng.Perm(len(hostWords) * len(sites))[:n] {
		out[i] = hostWords[at%len(hostWords)] + sites[at/len(hostWords)] + parent
	}
	return out
}

// sweep asks for each of the names once. The order differs each time.
func sweep(rng *rand.Rand, names []string, from time.Time, over time.Duration) []query {
	order := rng.Perm(len(names))
	return spread(rng, from, over, len(names), func(i int) query { return lookupAt(names[order[i]], from) })
}

func emitHistoryInventory(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server checks the same forty hosts every night at two, from the first night on.
	hosts, qs := inventory(rng, 40), server(rng, start, span)
	for d := start.Add(2 * time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, sweep(rng, hosts, d, 10*time.Minute)...)
	}
	return records(qs)
}

func emitHistoryInventoryLarge(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Another one has a hundred and fifty.
	hosts, qs := inventory(rng, 150), server(rng, start, span)
	for d := start.Add(3 * time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, sweep(rng, hosts, d, 30*time.Minute)...)
	}
	return records(qs)
}

func emitHistoryInventoryGrows(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The network of this one grows: thirty hosts on the first night, one or two more each night.
	hosts, qs := inventory(rng, 70), server(rng, start, span)
	n := 30
	for d := start.Add(time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, sweep(rng, hosts[:n], d, 10*time.Minute)...)
		n += 1 + rng.Intn(2)
	}
	return records(qs)
}

func emitHistoryAuditWeekly(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An audit of sixty hosts every Monday at five. The split holds three of them.
	hosts, qs := inventory(rng, 60), server(rng, start, span)
	for d := start.Add(5 * time.Hour); d.Before(start.Add(span)); d = d.Add(7 * day) {
		qs = append(qs, sweep(rng, hosts, d, 20*time.Minute)...)
	}
	return records(qs)
}

func emitHistoryWalkOffice(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A person's machine goes through forty names of a network it never asked about, on the
	// sixteenth day.
	from := start.Add(historyLearning + day + 14*time.Hour)
	return records(append(office(rng, start, span), sweep(rng, inventory(rng, 40), from, time.Hour)...))
}

func emitHistoryWalkInventory(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The server with the nightly inventory is taken over. An hour after the sweep of the
	// sixteenth night a program on it tries forty other names of the same network.
	names, qs := inventory(rng, 80), server(rng, start, span)
	for d := start.Add(2 * time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, sweep(rng, names[:40], d, 10*time.Minute)...)
	}
	from := start.Add(historyLearning + day + 3*time.Hour)
	return records(append(qs, sweep(rng, names[40:], from, 30*time.Minute)...))
}

func emitHistoryInventoryParts(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An inventory of a hundred and eighty hosts in three parts, one part each night in turn.
	hosts, qs := inventory(rng, 180), server(rng, start, span)
	for n, d := 0, start.Add(4*time.Hour); d.Before(start.Add(span)); n, d = n+1, d.Add(day) {
		qs = append(qs, sweep(rng, hosts[60*(n%3):][:60], d, 15*time.Minute)...)
	}
	return records(qs)
}

func emitHistoryWalkWithin(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The server with the nightly inventory is taken over by somebody careful: thirty other
	// names of the network are asked for during the sweep of the sixteenth night.
	names, qs := inventory(rng, 70), server(rng, start, span)
	for d := start.Add(2 * time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, sweep(rng, names[:40], d, 30*time.Minute)...)
	}
	from := start.Add(historyLearning + day + 2*time.Hour)
	return records(append(qs, sweep(rng, names[40:], from, 30*time.Minute)...))
}
