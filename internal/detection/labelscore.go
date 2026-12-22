package detection

// Scoring one subdomain: does its text read like words, or like generated characters?
//
// Raw entropy cannot answer that. A long readable label has more entropy than a short random
// one, and every short label is close to the most entropy its length allows. Two measures
// that account for length are used instead, and a subdomain must pass both:
//
//   - Bits of evidence. The text is read as a chain of vowels, consonants and digits, and two
//     explanations are compared: the way words in many languages alternate, and characters
//     drawn at random from an encoding alphabet. The log-likelihood ratio adds up along the
//     label, so a short label cannot collect much and a long random one collects a lot.
//   - Entropy ratio. The label's entropy divided by the entropy a random string of the same
//     length and alphabet is expected to have, which rejects padding and repetition.
//
// Only runs of minSegment or more characters between separators are read. That leaves out
// address octets, reversed IPv6 nibbles and counters without naming any zone they occur in.

import (
	"math"
	"strings"
	"sync"
)

const (
	// minSegment is the shortest run between separators that is read as text.
	minSegment = 4
	// maxScoredLabel is the longest run an entropy expectation is tabulated for; a DNS
	// label cannot be longer, and a longer total is compared with this length.
	maxScoredLabel = 63
)

// charClass is the alphabet the transition model reads: text start, then three classes.
type charClass int

const (
	classStart charClass = iota
	classVowel
	classConsonant
	classDigit
	classCount
)

// wordTransitions is P(next class | class) for words. The letter rows are measured over
// message-catalogue vocabulary in 23 languages folded to ASCII (each language weighted
// alike) and rounded; the digit row and the small digit columns are set by hand so that
// years, counters and version numbers read as ordinary text.
var wordTransitions = [classCount][classCount]float64{
	classStart:     {classVowel: 0.20, classConsonant: 0.70, classDigit: 0.10},
	classVowel:     {classVowel: 0.12, classConsonant: 0.84, classDigit: 0.04},
	classConsonant: {classVowel: 0.64, classConsonant: 0.32, classDigit: 0.04},
	classDigit:     {classVowel: 0.08, classConsonant: 0.17, classDigit: 0.75},
}

// encoding is one alphabet generated text may be drawn from.
type encoding struct {
	symbols int // alphabet size, which sets the expected entropy
	hexOnly bool
	step    [classCount][classCount]float64 // bits one transition adds
}

// newEncoding builds an alphabet from how many vowels (y included), consonants and digits
// it holds. A class it does not hold makes the alphabet impossible for that text.
func newEncoding(vowels, consonants, digits int, hexOnly bool) encoding {
	e := encoding{symbols: vowels + consonants + digits, hexOnly: hexOnly}
	counts := [classCount]int{classVowel: vowels, classConsonant: consonants, classDigit: digits}
	for from := classStart; from < classCount; from++ {
		for to := classVowel; to < classCount; to++ {
			p := float64(counts[to]) / float64(e.symbols)
			e.step[from][to] = math.Log2(p / wordTransitions[from][to]) // -Inf when p is 0
		}
	}
	return e
}

// encodings are the alphabets tried: hexadecimal, base32, base36 and letters only.
var encodings = [...]encoding{
	newEncoding(2, 4, 10, true),
	newEncoding(6, 20, 6, false),
	newEncoding(6, 20, 10, false),
	newEncoding(6, 20, 0, false),
}

// textScore is what one subdomain measured.
type textScore struct {
	bits    float64 // evidence for generated text over words; negative favours words
	entropy float64 // entropy as a share of what random text this long would have
	chars   int     // characters read
}

// scoreSubdomain scores the labels left of the registrable domain, lower-case and without a
// trailing dot. The work is linear in the length, which DNS caps at 253 characters.
func scoreSubdomain(sub string) textScore {
	var acc scoreAccumulator
	acc.hex = true
	for rest := sub; rest != ""; {
		var label string
		label, rest, _ = strings.Cut(rest, ".")
		if text, ok := readableIDN(label); ok {
			label = text
		}
		acc.addLabel(label)
	}
	return acc.score()
}

// scoreAccumulator sums the evidence over a subdomain's segments.
type scoreAccumulator struct {
	bits  [len(encodings)]float64
	freq  [36]int
	chars int
	hex   bool
}

// addLabel splits one label at every character that is not an ASCII letter or digit.
func (a *scoreAccumulator) addLabel(label string) {
	start := 0
	for i := 0; i <= len(label); i++ {
		if i < len(label) && symbolIndex(label[i]) >= 0 {
			continue
		}
		if i-start >= minSegment {
			a.addSegment(label[start:i])
		}
		start = i + 1
	}
}

func (a *scoreAccumulator) addSegment(seg string) {
	from := classStart
	for i := 0; i < len(seg); i++ {
		sym := symbolIndex(seg[i])
		to := classOf(seg[i])
		for e := range encodings {
			a.bits[e] += encodings[e].step[from][to]
		}
		a.freq[sym]++
		a.hex = a.hex && (sym < 6 || sym >= 26)
		from = to
	}
	a.chars += len(seg)
}

// score picks the alphabet that explains the text best and reports against it.
func (a *scoreAccumulator) score() textScore {
	if a.chars == 0 {
		return textScore{}
	}
	best, symbols := math.Inf(-1), 0
	for i, e := range encodings {
		if e.hexOnly && !a.hex {
			continue
		}
		if a.bits[i] > best {
			best, symbols = a.bits[i], e.symbols
		}
	}
	h := 0.0
	for _, n := range a.freq {
		if n > 0 {
			p := float64(n) / float64(a.chars)
			h -= p * math.Log2(p)
		}
	}
	return textScore{bits: best, entropy: h / expectedEntropy(symbols, a.chars), chars: a.chars}
}

// symbolIndex maps a-z to 0-25 and 0-9 to 26-35; anything else is a separator (-1).
func symbolIndex(c byte) int {
	switch {
	case c >= 'a' && c <= 'z':
		return int(c - 'a')
	case c >= '0' && c <= '9':
		return int(c-'0') + 26
	default:
		return -1
	}
}

func classOf(c byte) charClass {
	switch c {
	case 'a', 'e', 'i', 'o', 'u', 'y':
		return classVowel
	}
	if c >= '0' && c <= '9' {
		return classDigit
	}
	return classConsonant
}

// entropyTables holds the expected entropy per alphabet size and length, computed once.
var entropyTables = sync.OnceValue(func() map[int][maxScoredLabel + 1]float64 {
	tables := make(map[int][maxScoredLabel + 1]float64, len(encodings))
	for _, e := range encodings {
		var t [maxScoredLabel + 1]float64
		for n := 1; n <= maxScoredLabel; n++ {
			t[n] = uniformEntropy(e.symbols, n)
		}
		tables[e.symbols] = t
	}
	return tables
})

// expectedEntropy is the mean entropy of n random characters from an alphabet.
func expectedEntropy(symbols, n int) float64 {
	t := entropyTables()[symbols]
	return t[min(n, maxScoredLabel)]
}

// uniformEntropy is exact: each symbol's count in n uniform draws is binomial, so the mean
// entropy is log2(n) minus the expected sum of c*log2(c)/n over the alphabet.
func uniformEntropy(symbols, n int) float64 {
	p := 1 / float64(symbols)
	prob := math.Pow(1-p, float64(n)) // P(count = 0)
	sum := 0.0
	for c := 1; c <= n; c++ {
		prob *= float64(n-c+1) / float64(c) * p / (1 - p)
		sum += prob * float64(c) * math.Log2(float64(c))
	}
	return math.Log2(float64(n)) - float64(symbols)*sum/float64(n)
}
