package corpus

// Challenge behaviours for subdomain breadth: a client walking likely host names under one
// domain, and the ordinary ways a client meets many names under one parent.

import (
	"fmt"
	"math/rand"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

// hostWords are names people give to hosts, for the walks and for the look-alikes.
var hostWords = []string{"portal", "remote", "webmail", "owa", "citrix", "gitlab", "nexus", "sonar",
	"kibana", "prometheus", "vault", "consul", "ldap", "radius", "smtp", "imap", "ftp", "sftp", "backup",
	"archive", "intranet", "extranet", "partner", "billing", "crm", "erp", "payroll", "helpdesk",
	"support", "status", "monitor", "printer", "camera", "phone", "sip", "meet", "video", "media",
	"assets", "images", "shop", "cart", "checkout", "search", "blog", "forum", "news", "events",
	"careers", "legal", "finance", "sales", "marketing", "design", "training", "survey", "mobile",
	"beta", "demo", "sandbox", "preprod", "uat", "legacy", "old"}

// shuffled returns n host words in a random order.
func shuffled(rng *rand.Rand, n int) []string {
	out := make([]string, n)
	for i, at := range rng.Perm(len(hostWords))[:n] {
		out[i] = hostWords[at]
	}
	return out
}

func emitWalkBurst(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A word list in twenty minutes; most guesses do not exist.
	words, parent := shuffled(rng, 60), "."+label(rng, 7)+".example."
	return records(spread(rng, start.Add(span/2), 20*time.Minute, len(words), func(i int) query {
		q := query{name: words[i] + parent, qtype: typeA}
		if rng.Intn(20) < 17 {
			q.rcode = rcodeNXDomain
		}
		return q
	}))
}

func emitWalkSlow(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// One guess every five minutes against a zone that answers everything.
	words, parent := shuffled(rng, 36), "."+label(rng, 7)+".example."
	return records(spread(rng, start, span, len(words), func(i int) query {
		return query{name: words[i] + parent, qtype: typeA}
	}))
}

func emitWalkCompound(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Environment and role joined, as permutation tools do; half exist.
	words, parent := shuffled(rng, 45), "."+label(rng, 7)+".example."
	stages := []string{"dev-", "test-", "eu-", "us-"}
	return records(spread(rng, start, span/2, len(words), func(i int) query {
		return query{name: stages[rng.Intn(len(stages))] + words[i] + parent, qtype: typeA, rcode: rcodeNXDomain * rng.Intn(2)}
	}))
}

func emitWalkNumbered(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Numbered hosts in order. The same shape as a server farm, so a miss is expected.
	parent := "." + label(rng, 7) + ".example."
	return records(spread(rng, start, span/4, 30, func(i int) query {
		return query{name: fmt.Sprintf("srv%02d", i+1) + parent, qtype: typeA, rcode: rcodeNXDomain * rng.Intn(2)}
	}))
}

func emitIntranet(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Colleagues using their company's hosts: many names, shared and returned to.
	return records(spread(rng, start, span, 70, func(int) query {
		return query{name: hostWords[rng.Intn(30)] + ".our-company.example.", qtype: typeA}
	}))
}

func emitTenantSupport(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A support agent opening customer workspaces, most of them once.
	parent := "." + label(rng, 5) + "-desk.example."
	return records(spread(rng, start, span, 40, func(int) query {
		return query{name: plainWords[rng.Intn(len(plainWords))] + plainWords[rng.Intn(len(plainWords))] + parent, qtype: typeA}
	}))
}

func emitPersonalSites(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Readers of a hosting platform where every author has a subdomain; each reads others.
	return records(spread(rng, start, span, 45, func(int) query {
		return query{name: syllables(rng, 2+rng.Intn(3)) + ".personal-pages.example.", qtype: typeA}
	}))
}

func emitShards(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A map or video player spreading requests over numbered hosts.
	parent := "." + label(rng, 5) + "-tiles.example."
	kinds := []string{"tile", "mt", "edge-eu", "cache"}
	return records(spread(rng, start, span, 30, func(int) query {
		return query{name: fmt.Sprintf("%s%d", kinds[rng.Intn(len(kinds))], rng.Intn(60)) + parent, qtype: typeA}
	}))
}

func emitCloudConsole(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An audit tool calling every service of a cloud region once. One sweep of real, readable
	// names that nobody else asks for: close to a walk in every respect.
	services := []string{"compute", "storage", "identity", "tokens", "queue", "topics", "metrics", "logs",
		"events", "functions", "database", "warehouse", "search", "cache", "registry", "secrets", "keys",
		"network", "firewall", "balancer", "certificates", "billing", "config", "backup", "email", "workflow"}
	region := fmt.Sprintf(".region-%d.cloud-api.example.", rng.Intn(9))
	return records(spread(rng, start.Add(span/4), 10*time.Minute, len(services), func(i int) query {
		return query{name: services[i] + region, qtype: typeA}
	}))
}

func emitHostMonitor(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A monitor checking the same 25 hosts every hour.
	hosts, parent := shuffled(rng, 25), "."+label(rng, 5)+"-net.example."
	return records(spread(rng, start, span, 3*len(hosts), func(i int) query {
		return query{name: hosts[i%len(hosts)] + parent, qtype: typeA}
	}))
}
