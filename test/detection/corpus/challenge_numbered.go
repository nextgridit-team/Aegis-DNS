package corpus

// Challenge behaviours for numbered host names: walks that count upwards, and the ordinary ways a
// client meets many numbers, some of which do not exist.

import (
	"fmt"
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// missingOneIn answers "no such name" for about one query in n.
func missingOneIn(rng *rand.Rand, n int) int {
	if rng.Intn(n) == 0 {
		return rcodeNXDomain
	}
	return 0
}

func emitWalkFleet(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Four roles, numbers one to nine of each, over two hours. Two in three do not exist.
	parent := "." + label(rng, 7) + ".example."
	roles := shuffled(rng, 4)
	return records(spread(rng, start, 2*span/3, 36, func(i int) query {
		q := query{name: fmt.Sprintf("%s-%02d", roles[i/9], i%9+1) + parent, qtype: typeA, rcode: rcodeNXDomain}
		if rng.Intn(3) == 0 {
			q.rcode = 0
		}
		return q
	}))
}

func emitWalkMiddle(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// The number in the middle of the name, in a random order, in ten minutes. Two in five do
	// not exist. Each name is asked for by address and by IPv6 address.
	parent, order := "."+label(rng, 7)+".example.", rng.Perm(50)
	var out []query
	for i, q := range spread(rng, start.Add(span/2), 10*time.Minute, len(order), func(i int) query {
		return query{name: fmt.Sprintf("node%d-prod", order[i]+1) + parent, qtype: typeA}
	}) {
		if i%5 < 2 {
			q.rcode = rcodeNXDomain
		}
		second := q
		second.qtype, second.at = typeAAAA, q.at.Add(20*time.Millisecond)
		out = append(out, q, second)
	}
	return records(out)
}

func emitFarmRetired(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A batch job with an old list of forty workers, four of them retired. It asks once.
	parent, first := "."+label(rng, 5)+"-batch.example.", rng.Intn(10)
	return records(spread(rng, start.Add(span/3), 5*time.Minute, 40, func(i int) query {
		q := query{name: fmt.Sprintf("worker%02d", i+1) + parent, qtype: typeA}
		if i%10 == first {
			q.rcode = rcodeNXDomain
		}
		return q
	}))
}

func emitFlakyShards(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A player spreading requests over eighty content hosts, some of which have been drained.
	parent := "." + label(rng, 5) + "-media.example."
	return records(spread(rng, start, span, 60, func(int) query {
		return query{name: fmt.Sprintf("edge%d", rng.Intn(80)) + parent, qtype: typeA, rcode: missingOneIn(rng, 8)}
	}))
}

func emitRandomProbes(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A router checking every four minutes that names which cannot exist do not.
	parent := "." + label(rng, 5) + "-check.example."
	return records(spread(rng, start, span, 45, func(int) query {
		return query{name: fmt.Sprintf("probe%d", rng.Intn(1_000_000)) + parent, qtype: typeA, rcode: rcodeNXDomain}
	}))
}

func emitDeskInventory(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An inventory tool going through the numbered desktops of an office; those switched off
	// have no record. The same shape as a walk, so it may well be named.
	parent := "." + label(rng, 5) + "-office.example."
	return records(spread(rng, start.Add(span/4), 15*time.Minute, 60, func(i int) query {
		return query{name: fmt.Sprintf("pc-%03d", i+1) + parent, qtype: typeA, rcode: missingOneIn(rng, 3)}
	}))
}

func emitWalkShortNames(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Very short names, as abbreviations are, one after another; half do not exist.
	parent, stem := "."+label(rng, 7)+".example.", []string{"db", "vm", "fw", "dc", "sql"}[rng.Intn(5)]
	return records(spread(rng, start, span/2, 32, func(i int) query {
		return query{name: fmt.Sprintf("%s%d", stem, i+1) + parent, qtype: typeA, rcode: missingOneIn(rng, 2)}
	}))
}

func emitFarmLarge(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A scheduler going through all 120 machines of a cluster; one in ten is gone for good.
	parent, first := "."+label(rng, 5)+"-grid.example.", rng.Intn(10)
	return records(spread(rng, start.Add(span/4), 20*time.Minute, 120, func(i int) query {
		q := query{name: fmt.Sprintf("compute-%03d", i+1) + parent, qtype: typeA}
		if i%10 == first {
			q.rcode = rcodeNXDomain
		}
		return q
	}))
}

func emitFarmsMixed(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A monitoring agent with an old configuration: five groups of eight hosts, one or two of
	// each retired.
	parent, roles := "."+label(rng, 5)+"-ops.example.", shuffled(rng, 5)
	return records(spread(rng, start, span/3, 40, func(i int) query {
		q := query{name: fmt.Sprintf("%s%d", roles[i%5], i/5+1) + parent, qtype: typeA}
		if i/5 == 3 || (i/5 == 6 && i%2 == 0) {
			q.rcode = rcodeNXDomain
		}
		return q
	}))
}
