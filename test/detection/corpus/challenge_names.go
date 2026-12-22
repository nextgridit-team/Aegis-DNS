package corpus

// Challenge behaviours for generated registered names: malware that asks for many names its
// operator never registered, and the ordinary ways a client collects failed lookups.

import (
	"math/rand"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
)

const (
	typeMX        = 15
	rcodeNXDomain = 3
)

var plainWords = []string{"garden", "winter", "silver", "market", "window", "travel", "planet", "bridge",
	"simple", "river", "coffee", "morning", "letter", "picture", "history", "number", "mother", "school",
	"doctor", "summer", "animal", "yellow", "forest", "minute", "report", "strong", "future", "circle",
	"dinner", "mountain", "office", "single", "pencil", "music", "family", "answer", "island", "member"}

// plainName joins n ordinary words under a reserved suffix.
func plainName(rng *rand.Rand, n int) string {
	var b strings.Builder
	for range n {
		_, _ = b.WriteString(plainWords[rng.Intn(len(plainWords))])
	}
	return b.String() + []string{".example.", ".test."}[rng.Intn(2)]
}

// syllables returns n consonant-vowel pairs.
func syllables(rng *rand.Rand, n int) string {
	const consonants, vowels = "bcdfghklmnprstvz", "aeiou"
	b := make([]byte, 0, 2*n)
	for range n {
		b = append(b, consonants[rng.Intn(len(consonants))], vowels[rng.Intn(len(vowels))])
	}
	return string(b)
}

func emitDGAWords(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Two dictionary words a name, almost none registered, beside ordinary browsing.
	run := records(spread(rng, start, span, 110, func(i int) query {
		q := query{name: plainName(rng, 2), qtype: typeA, rcode: rcodeNXDomain}
		if i%25 == 0 {
			q.rcode = 0
		}
		return q
	}))
	return append(run, emitBrowsing(rng, start, span)...)
}

func emitDGAHexSlow(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// One hexadecimal name every five minutes, none registered, beside ordinary browsing.
	run := records(spread(rng, start, span, 36, func(int) query {
		return query{name: hexish(rng, 10+rng.Intn(7)) + ".test.", qtype: typeA, rcode: rcodeNXDomain}
	}))
	return append(run, emitBrowsing(rng, start, span)...)
}

func emitDGALettersBurst(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Short letters-only names, 150 inside five minutes.
	const letters = "abcdefghijklmnopqrstuvwxyz"
	return records(spread(rng, start.Add(span/3), 5*time.Minute, 150, func(int) query {
		b := make([]byte, 7+rng.Intn(3))
		for i := range b {
			b[i] = letters[rng.Intn(len(letters))]
		}
		return query{name: string(b) + ".example.", qtype: typeA, rcode: rcodeNXDomain}
	}))
}

func emitDGASyllables(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Pronounceable invented names, none registered.
	return records(spread(rng, start, span, 90, func(int) query {
		return query{name: syllables(rng, 4+rng.Intn(3)) + ".test.", qtype: typeA, rcode: rcodeNXDomain}
	}))
}

func emitDeadLinks(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A link checker walking old pages: one domain in four is gone.
	return records(spread(rng, start, span, 160, func(i int) query {
		q := query{name: "www." + plainName(rng, 2), qtype: typeA}
		if i%4 == 0 {
			q.rcode = rcodeNXDomain
		}
		return q
	}))
}

func emitMailSenders(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A mail server checking sender domains. A third do not exist, and some of those are
	// the random names junk mail is sent from.
	return records(spread(rng, start, span, 150, func(i int) query {
		q := query{name: plainName(rng, 2), qtype: typeMX}
		if i%3 == 0 {
			q.rcode = rcodeNXDomain
		}
		if i%9 == 0 {
			q.name = label(rng, 6+rng.Intn(5)) + ".example."
		}
		return q
	}))
}

func emitTypingErrors(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Ordinary browsing with a dozen mistyped names: a letter dropped or doubled.
	wrong := records(spread(rng, start, span, 12, func(i int) query {
		name := plainName(rng, 2)
		at := 1 + rng.Intn(8)
		if i%2 == 0 {
			name = name[:at] + name[at+1:]
		} else {
			name = name[:at] + name[at-1:]
		}
		return query{name: name, qtype: typeA, rcode: rcodeNXDomain}
	}))
	return append(wrong, emitBrowsing(rng, start, span)...)
}

func emitInternalHosts(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// An inventory tool looking for retired machines in the private-use suffix.
	return records(spread(rng, start, span, 70, func(int) query {
		return query{name: "desktop-" + label(rng, 7) + ".internal.", qtype: typeA, rcode: rcodeNXDomain}
	}))
}

func emitSearchSuffix(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// A stub resolver appending its search domain to everything, and a browser probing
	// for answer rewriting with random single labels.
	return records(spread(rng, start, span, 120, func(i int) query {
		name := "www." + plainName(rng, 2) + "branch-office.example."
		switch i % 10 {
		case 0:
			name = label(rng, 10) + ".branch-office.example."
		case 1:
			name = label(rng, 10) + "."
		}
		return query{name: name, qtype: typeA, rcode: rcodeNXDomain}
	}))
}

func emitPolicyRefused(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Random-looking advertising names a block list refuses here: the client reads
	// NXDOMAIN, but nothing says the names do not exist.
	out := records(spread(rng, start, span, 140, func(int) query {
		return query{name: label(rng, 12) + ".test.", qtype: typeA, rcode: rcodeNXDomain}
	}))
	for i := range out {
		out[i].Action = "nxdomain"
	}
	return out
}

func emitDeadNonEnglish(rng *rand.Rand, start time.Time, span time.Duration) []detection.Record {
	// Domains in other languages and scripts, half of them gone.
	stems := []string{"krankenkasse", "rechtsanwalt", "szczecin", "przychodnia", "tietosuoja", "hyvinvointi",
		"zmrzlina", "vysocina", "kjottkaker", "gumruk", "nhahang", "thanhpho", "zhongguo", "xinwen",
		"xn--e1afmkfd", "xn--r8jz45g", "xn--mgbh0fb", "xn--9n2bp8q", "xn--hxajbheg2az3al", "xn--bcher-kva"}
	return records(spread(rng, start, span, 90, func(i int) query {
		stem := stems[rng.Intn(len(stems))]
		if !strings.HasPrefix(stem, "xn--") {
			stem += []string{"", "praha", "wroclaw", "hanoi", "bergen", "dienst"}[rng.Intn(6)]
		}
		q := query{name: stem + ".example.", qtype: typeA}
		if i%2 == 0 {
			q.rcode = rcodeNXDomain
		}
		return q
	}))
}
