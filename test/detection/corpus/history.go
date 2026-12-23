package corpus

// The history split: clients with more than two weeks behind them, for detectors that must
// learn what is usual before they can say what is not.
//
// The other splits cover three hours. A detector that learns for a day or more is still
// learning when they end, and scores zero there whatever it is worth. Here every client has
// working hours, idle nights and weekends, and what tells an attack from its look-alikes
// begins on the fifteenth day, so a learning period of up to two weeks can be judged.
//
// The rules of the challenge split apply: a behaviour is added at the end of the list, before
// the change it judges, and is never edited afterwards to improve a score. The split has its
// own random stream and client ids, so it moves no other split and none moves it.
//
// Clients ask for far less than real ones, about sixteen names a working day, to fit two weeks
// into the corpus's size limit. The split says when a name was new and to whom. It says nothing
// about how busy a client usually is.

import (
	"fmt"
	"math/rand"
	"slices"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// History is the set of clients with more than two weeks of records.
const History Split = "history"

const (
	// historySeedOffset separates the history stream from the other two.
	historySeedOffset = 2_000_003
	// historyFirstID keeps the ids clear of the other splits however far those grow.
	historyFirstID = 1001

	day = 24 * time.Hour
	// historySpan is what the split covers; historyLearning is the part before anything
	// unusual begins.
	historySpan     = 17 * day
	historyLearning = 14 * day
)

// historyStart is a Monday, midnight. The days after the learning period are a Monday, a
// Tuesday and a Wednesday.
var historyStart = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

var historyBehaviours = []behaviour{
	{name: "history-new-beacon", attack: true, emit: emitHistoryNewBeacon},
	{name: "history-new-burst", attack: true, emit: emitHistoryNewBurst},
	{name: "history-new-few", attack: true, emit: emitHistoryNewFew},
	{name: "history-new-at-night", attack: true, emit: emitHistoryNewAtNight},
	{name: "history-server-new", attack: true, emit: emitHistoryServerNew},
	{name: "history-night-rate", attack: true, emit: emitHistoryNightRate},
	{name: "history-office", attack: false, emit: emitHistoryOffice},
	{name: "history-new-software", attack: false, emit: emitHistoryNewSoftware},
	{name: "history-news-site", attack: false, emit: emitHistoryNewsSite},
	{name: "history-newcomer", attack: false, emit: emitHistoryNewcomer},
	{name: "history-returning", attack: false, emit: emitHistoryReturning},
	{name: "history-team-tool", attack: false, shared: true, emit: emitHistoryTeamTool},
	{name: "history-rare-job", attack: false, emit: emitHistoryRareJob},
	{name: "history-vendor-moved", attack: false, emit: emitHistoryVendorMoved},
	{name: "history-monday-rush", attack: false, emit: emitHistoryMondayRush},
	// Added before the detector for new destinations; see history_destinations.go.
	{name: "history-new-by-day", attack: true, emit: emitHistoryNewByDay},
	{name: "history-appliance-new", attack: true, emit: emitHistoryApplianceNew},
	{name: "history-late-night", attack: false, emit: emitHistoryLateNight},
	{name: "history-server-upgrade", attack: false, emit: emitHistoryServerUpgrade},
	{name: "history-time-zone", attack: false, emit: emitHistoryTimeZone},
	{name: "history-till-new", attack: true, emit: emitHistoryTillNew},
	{name: "history-tablet-holiday", attack: false, emit: emitHistoryTabletHoliday},
	// Added before the detector looked at many new domains together; see history_bursts.go.
	{name: "history-burst-slow", attack: true, emit: emitHistoryBurstSlow},
	{name: "history-burst-server", attack: true, emit: emitHistoryBurstServer},
	{name: "history-burst-night", attack: true, emit: emitHistoryBurstNight},
	{name: "history-research", attack: false, emit: emitHistoryResearch},
	{name: "history-researcher", attack: false, emit: emitHistoryResearcher},
	{name: "history-mail-server", attack: false, emit: emitHistoryMailServer},
	{name: "history-conference", attack: false, emit: emitHistoryConference},
	// Added after the rule for many new domains was settled.
	{name: "history-burst-weekend", attack: true, emit: emitHistoryBurstWeekend},
	{name: "history-burst-busy", attack: true, emit: emitHistoryBurstBusy},
	{name: "history-feed-import", attack: false, emit: emitHistoryFeedImport},
	{name: "history-shopping", attack: false, emit: emitHistoryShopping},
	{name: "history-link-check", attack: false, emit: emitHistoryLinkCheck},
	// Added before servers were judged by a rule of their own; see history_servers.go.
	{name: "history-burst-camera", attack: true, emit: emitHistoryBurstCamera},
	{name: "history-burst-server-few", attack: true, emit: emitHistoryBurstServerFew},
	{name: "history-burst-server-fast", attack: true, emit: emitHistoryBurstServerFast},
	{name: "history-server-mirrors", attack: false, emit: emitHistoryServerMirrors},
	{name: "history-camera-firmware", attack: false, emit: emitHistoryCameraFirmware},
	{name: "history-server-install", attack: false, emit: emitHistoryServerInstall},
	{name: "history-server-images", attack: false, emit: emitHistoryServerImages},
	// Added after the first version of that rule. The previews changed it.
	{name: "history-burst-midnight", attack: true, emit: emitHistoryBurstMidnight},
	{name: "history-server-blocklists", attack: false, emit: emitHistoryServerBlocklists},
	{name: "history-server-previews", attack: false, emit: emitHistoryServerPreviews},
	{name: "history-server-partners", attack: false, emit: emitHistoryServerPartners},
	// Added after that rule was settled.
	{name: "history-burst-rounds", attack: true, emit: emitHistoryBurstRounds},
	{name: "history-server-patch-day", attack: false, emit: emitHistoryServerPatchDay},
	{name: "history-server-digests", attack: false, emit: emitHistoryServerDigests},
	// Added before measuring what tells a new service from a program that calls home; see
	// history_services.go.
	{name: "history-server-rotation", attack: true, emit: emitHistoryServerRotation},
	{name: "history-camera-loader", attack: true, emit: emitHistoryCameraLoader},
	{name: "history-server-shadow", attack: true, emit: emitHistoryServerShadow},
	{name: "history-server-agent", attack: false, emit: emitHistoryServerAgent},
	{name: "history-camera-moved", attack: false, emit: emitHistoryCameraMoved},
	{name: "history-server-backup", attack: false, emit: emitHistoryServerBackup},
	// Added after that measurement, against the two signals that looked useful in it.
	{name: "history-server-timer", attack: true, emit: emitHistoryServerTimer},
	{name: "history-camera-replaced", attack: true, emit: emitHistoryCameraReplaced},
	// Added before the breadth detector knew the names of earlier sweeps; see history_sweeps.go.
	{name: "history-inventory", attack: false, emit: emitHistoryInventory},
	{name: "history-inventory-large", attack: false, emit: emitHistoryInventoryLarge},
	{name: "history-inventory-grows", attack: false, emit: emitHistoryInventoryGrows},
	{name: "history-audit-weekly", attack: false, emit: emitHistoryAuditWeekly},
	{name: "history-walk-office", attack: true, emit: emitHistoryWalkOffice},
	{name: "history-walk-inventory", attack: true, emit: emitHistoryWalkInventory},
	// Added after that rule was settled.
	{name: "history-inventory-parts", attack: false, emit: emitHistoryInventoryParts},
	{name: "history-walk-within", attack: true, emit: emitHistoryWalkWithin},
	// Added before the frequency detector knew a client's usual hours; see history_rates.go.
	{name: "history-job-nightly", attack: false, emit: emitHistoryJobNightly},
	{name: "history-job-alternate", attack: false, emit: emitHistoryJobAlternate},
	{name: "history-job-grows", attack: false, emit: emitHistoryJobGrows},
	{name: "history-workday-rush", attack: false, emit: emitHistoryWorkdayRush},
	{name: "history-rate-beside", attack: true, emit: emitHistoryRateBeside},
	{name: "history-rate-above", attack: true, emit: emitHistoryRateAbove},
	{name: "history-rate-nights", attack: true, emit: emitHistoryRateNights},
	// Added after that rule was settled.
	{name: "history-job-long", attack: false, emit: emitHistoryJobLong},
	{name: "history-rate-after", attack: true, emit: emitHistoryRateAfter},
}

// generateHistory builds the history clients, one for each behaviour unless they share names.
func generateHistory(seed int64) []Client {
	// #nosec G404 -- reproducibility is the harness's contract; no security decision
	// reads this stream.
	rng := rand.New(rand.NewSource(seed + historySeedOffset))
	var out []Client
	for _, b := range historyBehaviours {
		instances := 1
		if b.shared {
			instances = sharedInstances
		}
		for range instances {
			recs := b.emit(rng, historyStart, historySpan)
			slices.SortStableFunc(recs, func(a, b detection.Record) int { return a.At.Compare(b.At) })
			out = append(out, Client{
				ID:        fmt.Sprintf("desk-%d", historyFirstID+len(out)),
				Tag:       "staff",
				Behaviour: b.name,
				Attack:    b.attack,
				Records:   recs,
			})
		}
	}
	return out
}

// everyone's domains: the sites and services most clients use, the networks that other sites
// load content from, and the tool a team starts to use.
var (
	sharedDomains  = pool(37, func(rng *rand.Rand) string { return syllables(rng, 3) + "-" + syllables(rng, 1) + ".example." })
	commonDomains  = sharedDomains[:20]
	contentDomains = sharedDomains[20:36]
	teamTool       = sharedDomains[36]
)

// oneOf picks one of the names.
func oneOf(rng *rand.Rand, names []string) string { return names[rng.Intn(len(names))] }

// hostOf names a host of a domain. A site is asked for under a few names, so what is new is the
// domain and not every name below it.
func hostOf(rng *rand.Rand, domain string) string {
	return oneOf(rng, []string{"", "www.", "api.", "static."}) + domain
}

// lookupAt is one answered address lookup.
func lookupAt(name string, at time.Time) query { return query{name: name, qtype: typeA, at: at} }

// officeDays emits a person's machine from one day up to another: about sixteen lookups between
// half past eight and half past five on a working day, a few at the weekend, none at night. Two
// in five are for domains everyone uses and most others for the person's own few; on most
// working days one or two are for a domain this person never asked for before.
func officeDays(rng *rand.Rand, own []string, from, to time.Time) []query {
	var qs []query
	for d := from; d.Before(to); d = d.Add(day) {
		n := 14 + rng.Intn(5)
		weekend := d.Weekday() == time.Saturday || d.Weekday() == time.Sunday
		if weekend {
			n = rng.Intn(4)
		}
		for range n {
			var domain string
			switch p := rng.Intn(100); {
			case p < 40:
				domain = oneOf(rng, commonDomains)
			case p < 47:
				domain = oneOf(rng, contentDomains)
			case p < 55 && !weekend:
				domain = ownDomains(rng, 1)[0]
			default:
				domain = oneOf(rng, own)
			}
			qs = append(qs, lookupAt(hostOf(rng, domain), d.Add(8*time.Hour+30*time.Minute+between(rng, 0, 9*time.Hour))))
		}
	}
	return qs
}

// office is a person's machine over the whole split.
func office(rng *rand.Rand, start time.Time, span time.Duration) []query {
	return officeDays(rng, ownDomains(rng, 8), start, start.Add(span))
}

// server emits a machine that asks for the same few names day and night, about every two hours.
func server(rng *rand.Rand, start time.Time, span time.Duration) []query {
	names := ownDomains(rng, 3)
	qs := repeat(start.Add(between(rng, 0, time.Hour)), start.Add(span), "", func() time.Duration {
		return between(rng, 100*time.Minute, 140*time.Minute)
	})
	for i := range qs {
		qs[i].name = hostOf(rng, names[i%len(names)])
	}
	return qs
}

func emitHistoryNewBeacon(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Infected on the fifteenth day at eleven: from then on, night and day, it asks for one
	// domain nobody used before, about every forty minutes.
	from := start.Add(historyLearning + 11*time.Hour)
	call := repeat(from, start.Add(span), "sync."+ownDomains(rng, 1)[0], func() time.Duration {
		return between(rng, 35*time.Minute, 45*time.Minute)
	})
	return records(append(office(rng, start, span), call...))
}

func emitHistoryNewBurst(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Forty domains nobody used before, in one hour of the sixteenth day, two lookups each.
	from := start.Add(historyLearning + day + 14*time.Hour)
	qs := office(rng, start, span)
	for _, d := range ownDomains(rng, 40) {
		at := jitter(rng, from, time.Hour)
		qs = append(qs, lookupAt(d, at), lookupAt("cdn."+d, at.Add(between(rng, time.Second, time.Minute))))
	}
	return records(qs)
}

func emitHistoryNewFew(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Three staging domains, a handful of lookups in all, among a working day's own new
	// domains. A single new domain says too little; this is expected to be missed.
	from := start.Add(historyLearning + day + 10*time.Hour)
	qs := office(rng, start, span)
	for _, d := range ownDomains(rng, 3) {
		at := jitter(rng, from, 4*time.Hour)
		qs = append(qs, lookupAt(d, at), lookupAt(d, at.Add(between(rng, 5*time.Minute, 20*time.Minute))))
	}
	return records(qs)
}

func emitHistoryNewAtNight(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A machine that is idle every night asks for one new domain thirty times between one and
	// five in the morning of the sixteenth day.
	from := start.Add(historyLearning + day + time.Hour)
	domain := ownDomains(rng, 1)[0]
	night := spread(rng, from, 4*time.Hour, 30, func(int) query { return lookupAt(hostOf(rng, domain), from) })
	return records(append(office(rng, start, span), night...))
}

func emitHistoryServerNew(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server that asked for three domains in two weeks asks for a fourth, a few times an
	// hour for an afternoon: the clearest case there is.
	from := start.Add(historyLearning + 13*time.Hour)
	domain := ownDomains(rng, 1)[0]
	calls := spread(rng, from, 5*time.Hour, 16, func(int) query { return lookupAt(domain, from) })
	return records(append(server(rng, start, span), calls...))
}

func emitHistoryNightRate(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Nothing new but the hour and the rate: an idle night, then four lookups a minute for
	// forty minutes, all for domains the client always used.
	own := ownDomains(rng, 8)
	from := start.Add(historyLearning + day + 2*time.Hour)
	run := spread(rng, from, 40*time.Minute, 160, func(int) query { return lookupAt(hostOf(rng, oneOf(rng, own)), from) })
	return records(append(officeDays(rng, own, start, start.Add(span)), run...))
}

func emitHistoryOffice(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Nothing begins. The day's one or two new domains go on as before.
	return records(office(rng, start, span))
}

func emitHistoryNewSoftware(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A program installed on the fifteenth day: four domains of its maker and suppliers at
	// once, and two of them again every three hours of each working day.
	from := start.Add(historyLearning + 10*time.Hour)
	maker := ownDomains(rng, 4)
	qs := office(rng, start, span)
	for _, d := range maker {
		qs = append(qs, lookupAt(hostOf(rng, d), from.Add(between(rng, 0, 2*time.Minute))))
	}
	for d := from; d.Before(start.Add(span)); d = d.Add(day) {
		for _, name := range []string{"update." + maker[0], "usage." + maker[1]} {
			for i := range 3 {
				qs = append(qs, lookupAt(name, d.Add(time.Duration(i)*3*time.Hour+between(rng, 5*time.Minute, 8*time.Minute))))
			}
		}
	}
	return records(qs)
}

func emitHistoryNewsSite(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A first visit to a news site, which loads content from ten networks many sites use and
	// from twenty-five domains nobody here has asked for, in under a minute. Two more pages
	// ask for a few of them again.
	from := start.Add(historyLearning + 12*time.Hour)
	qs := office(rng, start, span)
	qs = append(qs, lookupAt("www."+ownDomains(rng, 1)[0], from))
	parties := append(ownDomains(rng, 25), contentDomains[:10]...)
	for _, d := range parties {
		qs = append(qs, lookupAt(hostOf(rng, d), from.Add(between(rng, time.Second, 50*time.Second))))
	}
	for page := 1; page <= 2; page++ {
		for range 8 {
			at := from.Add(time.Duration(page)*7*time.Minute + between(rng, 0, 30*time.Second))
			qs = append(qs, lookupAt(hostOf(rng, oneOf(rng, parties)), at))
		}
	}
	return records(qs)
}

func emitHistoryNewcomer(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A new employee's machine, first seen on the fifteenth day. Setting it up asks for every
	// domain everyone uses and a few nobody does; everything is new to this client.
	first := start.Add(historyLearning)
	own := ownDomains(rng, 8)
	qs := officeDays(rng, own, first, start.Add(span))
	for _, d := range append(slices.Clone(commonDomains), own[:4]...) {
		qs = append(qs, lookupAt(hostOf(rng, d), first.Add(8*time.Hour+between(rng, 0, 30*time.Minute))))
	}
	return records(qs)
}

func emitHistoryReturning(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Used on the first day, then two weeks away, then back. On its return it catches up on
	// updates from its usual domains, some of which it has not asked for since.
	own := ownDomains(rng, 8)
	back := start.Add(15 * day)
	qs := append(officeDays(rng, own, start, start.Add(day)), officeDays(rng, own, back, start.Add(span))...)
	for _, d := range append(slices.Clone(own), own...) {
		qs = append(qs, lookupAt(hostOf(rng, d), start.Add(8*time.Hour+between(rng, 0, 30*time.Minute))),
			lookupAt(hostOf(rng, d), back.Add(8*time.Hour+between(rng, 0, 10*time.Minute))))
	}
	return records(qs)
}

func emitHistoryTeamTool(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Three people start to use the same new service within a morning, and keep using it.
	from := start.Add(historyLearning + 9*time.Hour)
	qs := office(rng, start, span)
	for d := from; d.Before(start.Add(span)); d = d.Add(day) {
		begin := d.Add(between(rng, 0, 2*time.Hour))
		qs = append(qs, spread(rng, begin, 6*time.Hour, 6, func(int) query { return lookupAt(hostOf(rng, teamTool), begin) })...)
	}
	return records(qs)
}

func emitHistoryRareJob(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A server's job that runs every two weeks and asks for a domain nothing else does. The
	// domain is new only to a detector that forgot the first run.
	domain := ownDomains(rng, 1)[0]
	qs := server(rng, start, span)
	for _, d := range []time.Duration{day, day + historyLearning} {
		run := start.Add(d + 3*time.Hour)
		qs = append(qs, spread(rng, run, 30*time.Minute, 12, func(int) query { return lookupAt("batch."+domain, run) })...)
	}
	return records(qs)
}

func emitHistoryVendorMoved(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An agent that reports about every two hours, day and night. On the fifteenth day its
	// maker moves the service to another domain, and the schedule goes on there.
	moved := start.Add(historyLearning + 7*time.Hour)
	next := func() time.Duration { return between(rng, 115*time.Minute, 125*time.Minute) }
	names := ownDomains(rng, 2)
	qs := append(office(rng, start, span), repeat(start.Add(between(rng, 0, time.Hour)), moved, "agent."+names[0], next)...)
	return records(append(qs, repeat(moved, start.Add(span), "agent."+names[1], next)...))
}

func emitHistoryMondayRush(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Every Monday at nine a report opens the same pages: four lookups a minute for twenty
	// minutes after an idle weekend, the last time on the fifteenth day.
	own := ownDomains(rng, 8)
	qs := officeDays(rng, own, start, start.Add(span))
	for d := start.Add(9 * time.Hour); d.Before(start.Add(span)); d = d.Add(7 * day) {
		qs = append(qs, spread(rng, d, 20*time.Minute, 80, func(int) query { return lookupAt(hostOf(rng, oneOf(rng, own)), d) })...)
	}
	return records(qs)
}
