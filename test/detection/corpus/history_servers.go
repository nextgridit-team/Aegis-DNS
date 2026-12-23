package corpus

// History behaviours for many new domains from machines that hardly ever take up one: an
// intruder's program on a server, and the work an administrator does there.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// camera emits an appliance that asks for its maker's two names every four hours.
func camera(rng *rand.Rand, start time.Time, span time.Duration) []query {
	maker := ownDomains(rng, 1)[0]
	qs := repeat(start.Add(between(rng, 0, time.Hour)), start.Add(span), "", func() time.Duration {
		return between(rng, 230*time.Minute, 250*time.Minute)
	})
	for i := range qs {
		qs[i].name = []string{"time.", "fw."}[i%2] + maker
	}
	return qs
}

// oneByOne asks for n new domains at even distances over a time.
func oneByOne(rng *rand.Rand, from time.Time, over time.Duration, n int) []query {
	list := ownDomains(rng, n)
	return spread(rng, from, over, n, func(i int) query { return lookupAt(list[i], from) })
}

func emitHistoryBurstCamera(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A camera is taken over and goes through fourteen new domains in twenty-five minutes.
	from := start.Add(historyLearning + day + between(rng, 0, 20*time.Hour))
	return records(append(camera(rng, start, span), oneByOne(rng, from, 25*time.Minute, 14)...))
}

func emitHistoryBurstServerFew(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a server tries six addresses in half an hour.
	from := start.Add(historyLearning + 20*time.Hour)
	return records(append(server(rng, start, span), oneByOne(rng, from, 30*time.Minute, 6)...))
}

func emitHistoryBurstServerFast(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Another one goes through forty in six minutes.
	from := start.Add(historyLearning + 3*time.Hour)
	return records(append(server(rng, start, span), oneByOne(rng, from, 6*time.Minute, 40)...))
}

func emitHistoryServerMirrors(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// After an upgrade the package manager tries six new mirrors in twenty-five minutes, and
	// keeps to one of them on the next two days.
	from := start.Add(historyLearning + 10*time.Hour)
	mirrors := ownDomains(rng, 6)
	qs := append(server(rng, start, span), spread(rng, from, 25*time.Minute, 24, func(i int) query {
		return lookupAt("mirror."+mirrors[i/4], from)
	})...)
	for d := 1; d <= 2; d++ {
		qs = append(qs, lookupAt("mirror."+mirrors[0], from.Add(time.Duration(d)*day)))
	}
	return records(qs)
}

func emitHistoryCameraFirmware(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// New firmware moves a camera to a cloud service: five new names in the first quarter of an
	// hour, then two of them once every four hours.
	from := start.Add(historyLearning + day + 9*time.Hour)
	cloud := ownDomains(rng, 5)
	qs := append(camera(rng, start, span), spread(rng, from, 15*time.Minute, 10, func(i int) query { return lookupAt("api."+cloud[i/2], from) })...)
	next := repeat(from.Add(4*time.Hour), start.Add(span), "", func() time.Duration { return between(rng, 230*time.Minute, 250*time.Minute) })
	for i := range next {
		next[i].name = "api." + cloud[i%2]
	}
	return records(append(qs, next...))
}

func emitHistoryServerInstall(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A new application is built on a server: its parts come from fourteen domains in three
	// minutes, and the build is repeated twice within the hour.
	from := start.Add(historyLearning + 14*time.Hour)
	parts := ownDomains(rng, 14)
	qs := server(rng, start, span)
	for i := range 3 {
		run := from.Add(time.Duration(i) * 25 * time.Minute)
		qs = append(qs, spread(rng, run, 3*time.Minute, len(parts), func(i int) query { return lookupAt("dl."+parts[i], run) })...)
	}
	return records(qs)
}

func emitHistoryServerImages(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Four container images are pulled one after another in half an hour, each from a registry
	// and its content network that nobody used before.
	from := start.Add(historyLearning + 2*day + 11*time.Hour)
	hosts := ownDomains(rng, 8)
	return records(append(server(rng, start, span), spread(rng, from, 30*time.Minute, 16, func(i int) query {
		return lookupAt([]string{"registry.", "blobs."}[i/2%2]+hosts[i/2], from)
	})...))
}

func emitHistoryBurstMidnight(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server that took up two new domains a week before. Around midnight a program on it goes
	// through twenty more in half an hour.
	from := start.Add(historyLearning + 2*day - 15*time.Minute)
	earlier := start.Add(historyLearning - 5*day + 10*time.Hour)
	qs := append(server(rng, start, span), oneByOne(rng, earlier, time.Hour, 2)...)
	return records(append(qs, oneByOne(rng, from, 30*time.Minute, 20)...))
}

func emitHistoryServerBlocklists(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server begins to fetch twenty public lists from twenty domains, all within a minute,
	// every six hours.
	lists := ownDomains(rng, 20)
	qs := server(rng, start, span)
	for run := start.Add(historyLearning + 9*time.Hour); run.Before(start.Add(span)); run = run.Add(6 * time.Hour) {
		qs = append(qs, spread(rng, run, time.Minute, len(lists), func(i int) query { return lookupAt("lists."+lists[i], run) })...)
	}
	return records(qs)
}

func emitHistoryServerPreviews(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A chat server begins to show previews of the links people post: a new site about every
	// twenty-five minutes of the working day.
	qs := server(rng, start, span)
	for d := start.Add(historyLearning + 9*time.Hour); d.Before(start.Add(span)); d = d.Add(day) {
		qs = append(qs, oneByOne(rng, d, 9*time.Hour, 22)...)
	}
	return records(qs)
}

func emitHistoryServerPartners(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An administrator enters the addresses of fifteen partners one after another, in half an
	// hour. The server checks each at once, and all of them every morning.
	from := start.Add(historyLearning + day + 13*time.Hour)
	partners := ownDomains(rng, 15)
	qs := append(server(rng, start, span), spread(rng, from, 30*time.Minute, len(partners), func(i int) query { return lookupAt("api."+partners[i], from) })...)
	morning := from.Add(18 * time.Hour)
	return records(append(qs, spread(rng, morning, time.Minute, len(partners), func(i int) query { return lookupAt("api."+partners[i], morning) })...))
}

func emitHistoryBurstRounds(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program on a camera tries four new domains at a time, every fifteen minutes, five times.
	from := start.Add(historyLearning + 2*day + between(rng, 0, 20*time.Hour))
	qs := camera(rng, start, span)
	for i := range 5 {
		qs = append(qs, oneByOne(rng, from.Add(time.Duration(i)*15*time.Minute), 30*time.Second, 4)...)
	}
	return records(qs)
}

func emitHistoryServerPatchDay(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Three applications on a server are updated in turn within an hour. Each brings three new
	// domains within a minute, and asks for them again when it starts.
	from := start.Add(historyLearning + 2*day + 21*time.Hour)
	qs := server(rng, start, span)
	for i := range 3 {
		run, hosts := from.Add(time.Duration(i)*20*time.Minute), ownDomains(rng, 3)
		qs = append(qs, spread(rng, run, 6*time.Minute, 6, func(i int) query { return lookupAt("update."+hosts[i%3], run) })...)
	}
	return records(qs)
}

func emitHistoryServerDigests(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server begins to check the links in a digest that arrives every half an hour through
	// one afternoon: three new sites at a time.
	from := start.Add(historyLearning + day + 13*time.Hour)
	qs := server(rng, start, span)
	for i := range 8 {
		qs = append(qs, oneByOne(rng, from.Add(time.Duration(i)*30*time.Minute), 20*time.Second, 3)...)
	}
	return records(qs)
}
