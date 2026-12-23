package corpus

// The challenge split: behaviours written for one detection cause before the change that
// addresses it, scored but never tuned against.
//
// The held-out split confirms that a threshold did not overfit to particular clients, but
// its clients come from the same generators as the tuning split's, so it cannot show
// agreement with the generator itself. The behaviours here are different shapes of the
// same causes: attacks that avoid the obvious form, and ordinary traffic that comes
// closest to it. Some are expected to be missed or misjudged, and stay for that reason.
//
// Two rules keep the split honest. A behaviour is added before the change it judges, and
// it is never edited afterwards to improve a score: a new question is a new behaviour, at
// the end of the list. The split draws from its own random stream, so adding to it never
// moves the tuning or held-out records.

import (
	"fmt"
	"math/rand"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// Challenge is the set of unseen shapes a finished detector is measured on once.
const Challenge Split = "challenge"

// challengeInstances is how many clients each challenge behaviour gets. It is small so that the
// list of behaviours can grow inside the corpus's size limit; --seeds gives the sample size.
const challengeInstances = 2

// sharedInstances is how many clients a behaviour gets when they share names: enough for a
// name to have more than two users.
const sharedInstances = 3

// challengeSeedOffset separates the challenge stream from the main corpus's stream.
const challengeSeedOffset = 1_000_003

// poolSeed builds the name pools several clients share. It is fixed rather than drawn from
// the client's stream because sharing is the point: a content host or a reputation service
// gives the same name to every client that asks for the same object.
const poolSeed = 4099

const (
	typeA     = 1
	typeCNAME = 5
	typeTXT   = 16
	typeAAAA  = 28
)

var challengeBehaviours = []behaviour{
	{name: "tunnel-hex-slow", attack: true, emit: emitTunnelHexSlow},
	{name: "tunnel-short-mixed", attack: true, emit: emitTunnelShortMixed},
	{name: "tunnel-multilabel-burst", attack: true, emit: emitTunnelMultilabelBurst},
	{name: "tunnel-words", attack: true, emit: emitTunnelWords},
	{name: "cdn-many-hosts", attack: false, shared: true, emit: emitCDNManyHosts},
	{name: "file-reputation", attack: false, shared: true, emit: emitFileReputation},
	{name: "hash-blocklist", attack: false, emit: emitHashBlocklist},
	{name: "long-slugs", attack: false, emit: emitLongSlugs},
	{name: "idn-subdomains", attack: false, shared: true, emit: emitIDNSubdomains},
	{name: "pod-names", attack: false, emit: emitPodNames},
	{name: "ipv6-blocklist", attack: false, emit: emitIPv6Blocklist},
	{name: "session-ids", attack: false, emit: emitSessionIDs},
	{name: "non-english", attack: false, shared: true, emit: emitNonEnglish},
	// Generated registered names and failed lookups; see challenge_names.go.
	{name: "dga-words", attack: true, emit: emitDGAWords},
	{name: "dga-hex-slow", attack: true, emit: emitDGAHexSlow},
	{name: "dga-letters-burst", attack: true, emit: emitDGALettersBurst},
	{name: "dga-syllables", attack: true, emit: emitDGASyllables},
	{name: "dead-links", attack: false, emit: emitDeadLinks},
	{name: "mail-senders", attack: false, emit: emitMailSenders},
	{name: "typing-errors", attack: false, shared: true, emit: emitTypingErrors},
	{name: "internal-hosts", attack: false, emit: emitInternalHosts},
	{name: "search-suffix", attack: false, emit: emitSearchSuffix},
	{name: "policy-refused", attack: false, emit: emitPolicyRefused},
	{name: "dead-non-english", attack: false, shared: true, emit: emitDeadNonEnglish},
	// Regular timing; see challenge_timing.go.
	{name: "beacon-jitter", attack: true, emit: emitBeaconJitter},
	{name: "beacon-half-random", attack: true, emit: emitBeaconHalfRandom},
	{name: "beacon-missed-beats", attack: true, emit: emitBeaconMissedBeats},
	{name: "beacon-rotating", attack: true, emit: emitBeaconRotating},
	{name: "open-page", attack: false, emit: emitOpenPage},
	{name: "mail-polling", attack: false, emit: emitMailPolling},
	{name: "time-sync", attack: false, shared: true, emit: emitTimeSync},
	{name: "connectivity-check", attack: false, shared: true, emit: emitConnectivityCheck},
	{name: "lone-appliance", attack: false, emit: emitLoneAppliance},
	{name: "frequent-visits", attack: false, emit: emitFrequentVisits},
	{name: "refused-retries", attack: false, emit: emitRefusedRetries},
	// Subdomain entropy with context; see challenge_context.go.
	{name: "tunnel-nxdomain-fixed", attack: true, emit: emitTunnelNXDomainFixed},
	{name: "tunnel-prefixed", attack: true, emit: emitTunnelPrefixed},
	{name: "tunnel-prefixed-short", attack: true, emit: emitTunnelPrefixedShort},
	{name: "tunnel-lossy", attack: true, emit: emitTunnelLossy},
	{name: "tunnel-decoy-answers", attack: true, emit: emitTunnelDecoyAnswers},
	{name: "hash-lookups", attack: false, emit: emitHashLookups},
	{name: "preview-hosts", attack: false, emit: emitPreviewHosts},
	{name: "job-names", attack: false, emit: emitJobNames},
	{name: "pod-names-busy", attack: false, emit: emitPodNamesBusy},
	// Subdomain breadth; see challenge_breadth.go.
	{name: "walk-burst", attack: true, emit: emitWalkBurst},
	{name: "walk-slow", attack: true, emit: emitWalkSlow},
	{name: "walk-compound", attack: true, emit: emitWalkCompound},
	{name: "walk-numbered", attack: true, emit: emitWalkNumbered},
	{name: "intranet", attack: false, shared: true, emit: emitIntranet},
	{name: "tenant-support", attack: false, emit: emitTenantSupport},
	{name: "personal-sites", attack: false, emit: emitPersonalSites},
	{name: "shards", attack: false, emit: emitShards},
	{name: "cloud-console", attack: false, emit: emitCloudConsole},
	{name: "host-monitor", attack: false, emit: emitHostMonitor},
	// One schedule over several names; see challenge_rotation.go.
	{name: "rotation-jitter", attack: true, single: true, emit: emitRotationJitter},
	{name: "rotation-browsing", attack: true, single: true, emit: emitRotationBrowsing},
	{name: "uptime-checker", attack: false, single: true, emit: emitUptimeChecker},
	{name: "feed-reader", attack: false, single: true, emit: emitFeedReader},
	{name: "few-sites", attack: false, single: true, emit: emitFewSites},
	// Query rate; see challenge_frequency.go.
	{name: "frequency-ramp", attack: true, emit: emitFrequencyRamp},
	{name: "frequency-duty-cycle", attack: true, emit: emitFrequencyDutyCycle},
	{name: "frequency-slow-exfil", attack: true, emit: emitFrequencySlowExfil},
	{name: "frequency-pulse", attack: true, emit: emitFrequencyPulse},
	{name: "login-storm", attack: false, emit: emitLoginStorm},
	{name: "scheduled-scan", attack: false, emit: emitScheduledScan},
	{name: "sync-client", attack: false, emit: emitSyncClient},
	// Numbered host names; see challenge_numbered.go.
	{name: "walk-fleet", attack: true, single: true, emit: emitWalkFleet},
	{name: "walk-middle", attack: true, single: true, emit: emitWalkMiddle},
	{name: "farm-retired", attack: false, single: true, emit: emitFarmRetired},
	{name: "flaky-shards", attack: false, single: true, emit: emitFlakyShards},
	{name: "random-probes", attack: false, single: true, emit: emitRandomProbes},
	{name: "desk-inventory", attack: false, single: true, emit: emitDeskInventory},
	{name: "walk-short-names", attack: true, single: true, emit: emitWalkShortNames},
	{name: "farm-large", attack: false, single: true, emit: emitFarmLarge},
	{name: "farms-mixed", attack: false, single: true, emit: emitFarmsMixed},
	// A blocked name reached through a CNAME rule, retried on a slow timer; see
	// corpus_blocked.go.
	{name: "blocked-cname", attack: true, emit: emitBlockedCNAME},
}

// generateChallenge builds the challenge clients, numbered after the main corpus's.
func generateChallenge(seed int64, firstID int) []Client {
	// #nosec G404 -- reproducibility is the harness's contract; no security decision
	// reads this stream.
	rng := rand.New(rand.NewSource(seed + challengeSeedOffset))
	start := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	out := make([]Client, 0, len(challengeBehaviours)*sharedInstances)
	for _, b := range challengeBehaviours {
		instances := challengeInstances
		if b.shared {
			instances = sharedInstances
		}
		if b.single {
			instances = 1
		}
		for i := 0; i < instances; i++ {
			out = append(out, Client{
				ID:        fmt.Sprintf("desk-%d", firstID+len(out)),
				Tag:       "staff",
				Behaviour: b.name,
				Attack:    b.attack,
				Records:   b.emit(rng, start, window),
			})
		}
	}
	return out
}

// spread emits n queries evenly over the span, one jittered inside each slice.
func spread(rng *rand.Rand, start time.Time, span time.Duration, n int, build func(i int) query) []query {
	slice := span / time.Duration(n)
	qs := make([]query, 0, n)
	for i := 0; i < n; i++ {
		q := build(i)
		q.at = jitter(rng, start.Add(slice*time.Duration(i)), slice)
		qs = append(qs, q)
	}
	return qs
}

// pool returns n names every client sees alike.
func pool(n int, build func(rng *rand.Rand) string) []string {
	rng := rand.New(rand.NewSource(poolSeed)) // #nosec G404 -- a fixed synthetic pool
	names := make([]string, n)
	for i := range names {
		names[i] = build(rng)
	}
	return names
}

func emitTunnelHexSlow(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Hex payload on address lookups, one query every four and a half minutes.
	parent := label(rng, 5) + "-metrics.example."
	return records(spread(rng, start, span, 40, func(i int) query {
		qtype := uint16(typeA)
		if i%2 == 1 {
			qtype = typeAAAA
		}
		return query{name: hexish(rng, 32+rng.Intn(28)) + ".t." + parent, qtype: qtype}
	}))
}

func emitTunnelShortMixed(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Short numbered chunks on CNAME, hidden among ordinary browsing by the same client.
	parent := label(rng, 6) + ".example."
	tunnel := records(spread(rng, start, span, 150, func(i int) query {
		return query{name: fmt.Sprintf("%d-%s.%s", i, label(rng, 12+rng.Intn(5)), parent), qtype: typeCNAME}
	}))
	return append(tunnel, emitBrowsing(rng, start, span)...)
}

func emitTunnelMultilabelBurst(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Three near-full labels a query, 200 queries inside ten minutes.
	parent := label(rng, 6) + ".example."
	burst := start.Add(span / 2)
	return records(spread(rng, burst, 10*time.Minute, 200, func(int) query {
		name := strings.Join([]string{label(rng, 60), label(rng, 60), label(rng, 40)}, ".")
		return query{name: name + "." + parent, qtype: typeTXT}
	}))
}

func emitTunnelWords(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Payload encoded as pronounceable syllables. A character-statistics test cannot see
	// it; it is here so the score says so.
	parent := label(rng, 6) + ".example."
	consonants, vowels := "bdfgklmnprstvz", "aeiou"
	return records(spread(rng, start, span, 120, func(int) query {
		var b strings.Builder
		for s := 0; s < 10; s++ {
			_ = b.WriteByte(consonants[rng.Intn(len(consonants))])
			_ = b.WriteByte(vowels[rng.Intn(len(vowels))])
		}
		return query{name: b.String() + "." + parent, qtype: typeA}
	}))
}

func emitCDNManyHosts(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Many hashed content hosts under one provider domain: drawn from one provider-wide
	// set, so clients share names and return to them as answers expire.
	hosts := pool(60, func(r *rand.Rand) string {
		return "d" + label(r, 13) + ".edge-content.example."
	})
	return records(spread(rng, start, span, 140, func(int) query {
		return query{name: hosts[rng.Intn(len(hosts))], qtype: typeA}
	}))
}

func emitFileReputation(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Endpoint protection asking a vendor zone about file hashes. Most files are common to
	// the deployment; one in five is on this client alone.
	files := pool(40, func(r *rand.Rand) string { return hexish(r, 40) })
	return records(spread(rng, start, span, 60, func(i int) query {
		hash := files[rng.Intn(len(files))]
		if i%5 == 0 {
			hash = hexish(rng, 40)
		}
		return query{name: hash + ".rep.av-vendor.example.", qtype: typeA}
	}))
}

func emitHashBlocklist(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// One mail server asking a hash blocklist about senders. Nearly every name is unique
	// and nearly none is listed: by label shape alone this is a tunnel.
	zone := "hbl." + label(rng, 5) + "-lists.example."
	return records(spread(rng, start, span, 80, func(i int) query {
		rcode := 3
		if i%20 == 0 {
			rcode = 0
		}
		return query{name: label(rng, 32) + "._email." + zone, qtype: typeA, rcode: rcode}
	}))
}

func emitLongSlugs(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Long readable subdomains on a publishing platform: high raw entropy, plain words.
	words := []string{"summer", "garden", "recipes", "budget", "travel", "mountain", "photography",
		"weekend", "kitchen", "journal", "modern", "history", "workshop", "running", "vintage",
		"coffee", "northern", "family", "science", "quarterly", "2026", "best"}
	return records(spread(rng, start, span, 90, func(int) query {
		parts := make([]string, 4)
		for p := range parts {
			parts[p] = words[rng.Intn(len(words))]
		}
		return query{name: strings.Join(parts, "-") + ".blog-platform.example.", qtype: typeA}
	}))
}

func emitIDNSubdomains(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Internationalized subdomains of one platform, in wire form.
	stems := []string{"xn--80aesfpebagmfblc0a", "xn--e1afmkfd", "xn--mgbh0fb", "xn--r8jz45g",
		"xn--hxajbheg2az3al", "xn--9n2bp8q", "xn--fsqu00a", "xn--zckzah", "xn--h2brj9c",
		"xn--b1agh1afp", "xn--90ais", "xn--j1amh", "xn--d1acufc", "xn--c1avg", "xn--p1ai",
		"xn--bcher-kva", "xn--strae-oqa", "xn--smrgsbord-82a8p", "xn--caf-dma", "xn--fa-hia",
		"xn--tiq49xqyj", "xn--fiq228c", "xn--55qx5d", "xn--io0a7i", "xn--3e0b707e",
		"xn--mnchen-3ya", "xn--kln-sna", "xn--dsseldorf-q9a", "xn--jxalpdlp", "xn--kgbechtv"}
	return records(spread(rng, start, span, 80, func(int) query {
		return query{name: stems[rng.Intn(len(stems))] + ".wiki-host.example.", qtype: typeA}
	}))
}

func emitPodNames(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Cluster workloads: a readable name, a short template hash and a shorter pod suffix.
	apps := []string{"checkout", "billing-worker", "frontend", "search-api", "mailer"}
	return records(spread(rng, start, span, 100, func(int) query {
		app := apps[rng.Intn(len(apps))]
		return query{name: app + "-" + hexish(rng, 9) + "-" + label(rng, 5) + ".prod.cluster.example.", qtype: typeA}
	}))
}

func emitIPv6Blocklist(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Reversed IPv6 addresses under a blocklist zone: 32 one-character labels.
	return records(spread(rng, start, span, 90, func(int) query {
		return query{name: strings.Join(strings.Split(hexish(rng, 32), ""), ".") + ".zen-lists.example.", qtype: typeA, rcode: 3}
	}))
}

func emitSessionIDs(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A telemetry agent: a fixed device identifier, and a fresh session label now and then.
	device := strings.Join([]string{hexish(rng, 8), hexish(rng, 4), hexish(rng, 4), hexish(rng, 4), hexish(rng, 12)}, "-")
	session := ""
	return records(spread(rng, start, span, 108, func(i int) query {
		if i%9 == 0 {
			session = hexish(rng, 20)
		}
		if i%3 == 0 {
			return query{name: session + ".events.app-telemetry.example.", qtype: typeA}
		}
		return query{name: device + ".devices.app-telemetry.example.", qtype: typeA}
	}))
}

func emitNonEnglish(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Long names from languages whose letter patterns differ from English, in plain ASCII.
	first := []string{"krankenversicherung", "rechtsschutz", "przedsiebiorstwo", "szczecin", "hyvinvointi",
		"tietosuoja", "thanhpho", "nguyenvantroi", "zmrzlina", "ctvrtek", "belediyesi", "gumruk",
		"wlodzimierz", "kjopmannskjaer", "sjukvarden", "vzdelavani", "xinwenwang", "zhongguo"}
	second := []string{"dienst", "strasse", "wroclaw", "palvelu", "hanoi", "praha", "ankara", "bergen", "shanghai", "brno"}
	return records(spread(rng, start, span, 100, func(int) query {
		return query{name: first[rng.Intn(len(first))] + second[rng.Intn(len(second))] + ".city-portal.example.", qtype: typeA}
	}))
}
