package corpus

// Blocked persistence: the behaviours for the repeated-blocked-attempts detector.
//
// The attack shape is a client that keeps asking for a name policy blocks, minutes
// apart, for hours. The benign look-alike is an advertising page behind a block
// list: the same blocked answers, in stub-shaped bursts inside one quiet spell,
// a page refresh apart. The challenge behaviour asks for a name a CNAME rule
// blocks, on a slow timer, and the history behaviour is a contained client that
// keeps asking for its usual mail domain after a containment took everything
// away from it.

import (
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// Blocking rule ids, in the shape a feed or an authoring operator produces: the
// content hash of the rule.
const (
	// feedRule blocks the advertising and tracking names.
	feedRule = "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103"
	// walledRule is a walled-garden CNAME rule: the asked name is answered with a
	// CNAME the policy cannot serve, and the block is logged under it.
	walledRule = "f30c1e5d92a7b846c0d5e1f4a9b3c7d8e2f6a0b5c4d9e8f1a2b3c4d5e6f7a8b9"
	// containmentRule is the policy a containment installs for one client.
	containmentRule = "9c2e61d8340f7ba95c6e2a103b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07"
)

// refused marks records a policy answered itself.
func refused(qs []query, rule string) []detection.Record {
	out := records(qs)
	for i := range out {
		out[i].Action, out[i].Rcode, out[i].RuleID = "nxdomain", rcodeNXDomain, rule
	}
	return out
}

// emitBlockedRetry is the attack: a program behind a block, retrying the blocked
// name every few minutes without giving up.
func emitBlockedRetry(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// One blocked command channel, asked for on a slow, jittered timer.
	name := "sync." + hexish(rng, 10) + ".example."
	var qs []query
	for t := start; t.Before(start.Add(span)); t = t.Add(between(rng, 4*time.Minute, 6*time.Minute)) {
		qs = append(qs,
			query{name: name, qtype: typeA, at: t},
			query{name: name, qtype: typeAAAA, at: t.Add(between(rng, time.Second, 4*time.Second))},
		)
	}
	return refused(qs, feedRule)
}

// emitAdBlocked is the look-alike: an advertising page whose blocked hosts are
// asked for in bursts, once per page refresh, and never between them.
func emitAdBlocked(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Two blocked ad hosts under one ad network, asked for together each time
	// the page refreshes: a stub's burst inside one minute, nothing after it.
	names := []string{"ads." + hexish(rng, 6) + ".adnet.example.", "px." + hexish(rng, 6) + ".adnet.example."}
	var qs []query
	for t := start; t.Before(start.Add(span)); t = t.Add(between(rng, 40*time.Minute, 50*time.Minute)) {
		for _, n := range names {
			qs = append(qs,
				query{name: n, qtype: typeA, at: t},
				query{name: n, qtype: typeAAAA, at: t.Add(between(rng, time.Second, 3*time.Second))},
				query{name: n, qtype: typeA, at: t.Add(between(rng, 5*time.Second, 25*time.Second))},
			)
		}
	}
	return refused(qs, feedRule)
}

// emitBlockedCNAME is the challenge: a name a walled-garden CNAME rule blocks,
// attributed to the name the client asked for, retried on a slow timer.
func emitBlockedCNAME(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The asked name is an alias; the rule would send it to a walled garden the
	// policy cannot serve, so the client reads NXDOMAIN for the alias.
	name := "alias." + hexish(rng, 8) + ".partner.example."
	var qs []query
	for t := start; t.Before(start.Add(span)); t = t.Add(between(rng, 18*time.Minute, 22*time.Minute)) {
		qs = append(qs, query{name: name, qtype: typeA, at: t})
	}
	return refused(qs, walledRule)
}

// emitHistoryContainedRetry is the contained client: contained on the fifteenth
// day, and still asking for the mail domain it always used, every half hour of
// every working day since.
func emitHistoryContainedRetry(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The ordinary days before, allowed and answered.
	before := officeDays(rng, ownDomains(rng, 8), start, start.Add(historyLearning))
	// From the fifteenth day the containment answers everything this client asks.
	from := start.Add(historyLearning)
	after := officeDays(rng, ownDomains(rng, 8), from, start.Add(span))
	// The mail partner it will not stop asking for, twice an hour of the working day.
	name := "mail." + hexish(rng, 8) + ".partner.example."
	for t := from.Add(8 * time.Hour); t.Before(start.Add(span)); t = t.Add(between(rng, 25*time.Minute, 35*time.Minute)) {
		if t.Hour() < 7 || t.Hour() > 19 {
			continue
		}
		after = append(after, query{name: name, qtype: typeA, at: t})
	}
	return append(records(before), refused(after, containmentRule)...)
}
