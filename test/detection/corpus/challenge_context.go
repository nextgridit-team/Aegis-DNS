package corpus

// Challenge behaviours for subdomain entropy with context: lookups keyed by a hash and
// machine-made workload names, and tunnels that come close to either.

import (
	"fmt"
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// draw returns n characters from an alphabet.
func draw(rng *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return string(b)
}

// clusterAlphabet leaves out vowels and look-alike digits, as orchestrators do so that a
// generated name never spells a word.
const clusterAlphabet = "bcdfghjklmnpqrstvwxz2456789"

func emitTunnelNXDomainFixed(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Upload only: equal chunks the length of a common digest, every answer NXDOMAIN.
	parent := ".q." + label(rng, 6) + ".example."
	return records(spread(rng, start, span, 90, func(int) query {
		return query{name: label(rng, 32) + parent, qtype: typeA, rcode: rcodeNXDomain}
	}))
}

func emitTunnelPrefixed(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A readable word in front of every payload.
	parent := "." + label(rng, 6) + ".example."
	return records(spread(rng, start, span, 80, func(int) query {
		return query{name: "image-" + label(rng, 28+rng.Intn(12)) + parent, qtype: typeTXT}
	}))
}

func emitTunnelPrefixedShort(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The same with short payloads, more often.
	parent := "." + label(rng, 6) + ".example."
	return records(spread(rng, start, span, 100, func(int) query {
		return query{name: "sync-" + label(rng, 16+rng.Intn(5)) + parent, qtype: typeA}
	}))
}

func emitTunnelLossy(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Equal digest-length chunks through a server that fails one query in ten.
	parent := "." + label(rng, 6) + ".example."
	return records(spread(rng, start, span, 80, func(int) query {
		q := query{name: hexish(rng, 40) + parent, qtype: typeTXT}
		if rng.Intn(10) == 0 {
			q.rcode = rcodeNXDomain
		}
		return q
	}))
}

func emitTunnelDecoyAnswers(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Upload only, copying a hash lookup service in every respect: digest-length chunks,
	// nearly all NXDOMAIN, a positive answer now and then.
	parent := "." + label(rng, 6) + ".example."
	return records(spread(rng, start, span, 80, func(int) query {
		q := query{name: label(rng, 32) + parent, qtype: typeA, rcode: rcodeNXDomain}
		if rng.Intn(15) == 0 {
			q.rcode = 0
		}
		return q
	}))
}

func emitHashLookups(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A mail filter asking about attachment and address hashes; one in twenty-five is
	// listed, at random, so some clients wait long for a first positive answer.
	zone := ".ebl." + label(rng, 5) + "-reputation.example."
	digest := func() string { return hexish(rng, 40) }
	if rng.Intn(2) == 0 {
		digest = func() string { return label(rng, 52) }
	}
	return records(spread(rng, start, span, 85, func(int) query {
		q := query{name: digest() + zone, qtype: typeA, rcode: rcodeNXDomain}
		if rng.Intn(25) == 0 {
			q.rcode = 0
		}
		return q
	}))
}

func emitPreviewHosts(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Preview deployments: project, build identifier, team.
	projects := []string{"storefront", "docs-site", "admin-panel", "landing"}
	return records(spread(rng, start, span, 90, func(int) query {
		name := projects[rng.Intn(len(projects))] + "-" + draw(rng, "abcdefghijklmnopqrstuvwxyz0123456789", 9) + "-webteam.preview-hosting.example."
		return query{name: name, qtype: typeA}
	}))
}

func emitJobNames(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Scheduled cluster jobs: name, schedule number, pod suffix.
	jobs := []string{"nightly-report", "cache-cleanup", "invoice-export"}
	return records(spread(rng, start, span, 90, func(i int) query {
		name := fmt.Sprintf("%s-%d-%s.jobs.cluster.example.", jobs[rng.Intn(len(jobs))], 29700000+i, draw(rng, clusterAlphabet, 5))
		return query{name: name, qtype: typeA}
	}))
}

func emitPodNamesBusy(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A larger cluster than pod-names: more pods, and generated parts without vowels.
	apps := []string{"orders", "payment-gateway", "inventory", "session-store", "notifier", "report-builder"}
	return records(spread(rng, start, span, 150, func(int) query {
		app := apps[rng.Intn(len(apps))]
		name := app + "-" + draw(rng, clusterAlphabet, 8+rng.Intn(3)) + "-" + draw(rng, clusterAlphabet, 5) + ".svc.platform.example."
		return query{name: name, qtype: typeA}
	}))
}
