package detection

import (
	"math"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"
)

const base32Alphabet = "abcdefghijklmnopqrstuvwxyz234567"

func randomText(rng *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return string(b)
}

// TestReadableSubdomainsDoNotScore covers text that raw entropy confuses with a payload:
// long words in several languages, and the structured names infrastructure produces.
func TestReadableSubdomainsDoNotScore(t *testing.T) {
	threshold := float64(DefaultSubdomainEntropyConfig().MinBits)
	for _, sub := range []string{
		"www", "a", "summer-garden-recipes-photography", "krankenversicherungsdienst",
		"przedsiebiorstwo", "tietosuojavaltuutettu", "belediyesi-istanbul",
		"_acme-challenge.login", "_ldap._tcp.site", "selector1._domainkey", "s20261222._domainkey",
		"ec2-203-0-113-77.compute", "77.113.0.203",
		strings.Repeat("a.0.f.1.", 7) + "b.2.c.3",
		"1766394000123456", "v2026-12-22",
		"xn--80aesfpebagmfblc0a", "xn--mgbh0fb", "xn--r8jz45g", "xn--bcher-kva",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		s := scoreSubdomain(sub)
		if s.bits >= threshold && s.entropy >= entropyMinRatio {
			t.Errorf("%q reads as generated text: %.1f bits, entropy ratio %.2f", sub, s.bits, s.entropy)
		}
	}
}

// TestGeneratedSubdomainsScoreWithLength pins the length-aware half: evidence grows with
// the label, so nearly every payload-sized label counts and fewer short ones do.
func TestGeneratedSubdomainsScoreWithLength(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	threshold := float64(DefaultSubdomainEntropyConfig().MinBits)
	share := func(alphabet string, n int) float64 {
		hits := 0
		for i := 0; i < 2000; i++ {
			if s := scoreSubdomain(randomText(rng, alphabet, n)); s.bits >= threshold && s.entropy >= entropyMinRatio {
				hits++
			}
		}
		return float64(hits) / 2000
	}
	for name, alphabet := range map[string]string{"base32": base32Alphabet, "hex": "0123456789abcdef"} {
		short, medium, long := share(alphabet, 6), share(alphabet, 16), share(alphabet, 40)
		if long < 0.95 || short >= medium || medium >= long {
			t.Errorf("%s: shares %.2f, %.2f, %.2f at 6, 16 and 40 characters; want them rising to nearly all", name, short, medium, long)
		}
	}
}

// TestDecodePunycode checks the decoder against RFC 3492 section 7.1 and refuses what does
// not decode.
func TestDecodePunycode(t *testing.T) {
	for in, want := range map[string]string{
		"egbpdaj6bu4bxfgehfvwxn":   "ليهمابتكلموشعربي؟",
		"ihqwcrb4cv8a8dqg056pqjye": "他们为什么不说中文",
		"bcher-kva":                "bücher",
		"n3h":                      "☃",
	} {
		got, ok := decodePunycode(in)
		if !ok || string(got) != want {
			t.Errorf("decode %q = %q, %v; want %q", in, string(got), ok, want)
		}
	}
	for _, in := range []string{"", "abc-", "99999999999", "a_b", "é"} {
		if got, ok := decodePunycode(in); ok {
			t.Errorf("decode %q accepted as %q", in, string(got))
		}
	}
}

// TestDecodedTextMustBeOneScript refuses labels that decode, but to characters no word has.
func TestDecodedTextMustBeOneScript(t *testing.T) {
	for label, readable := range map[string]bool{
		"xn--e1afmkfd":       true,  // Cyrillic
		"xn--r8jz45g":        true,  // kana and kanji together
		"xn--gfbb7pinh42j6w": false, // Hebrew beside Arabic
		"xn--suagbx2shudtai": false, // unassigned characters
		"xn--abc-":           false, // does not decode
		"plain":              false,
	} {
		if _, ok := readableIDN(label); ok != readable {
			t.Errorf("%s: readable=%v, want %v", label, ok, readable)
		}
	}
}

// TestUniformEntropyMatchesSampling checks the closed form against drawn strings.
func TestUniformEntropyMatchesSampling(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for _, n := range []int{8, 24, 63} {
		sum := 0.0
		for i := 0; i < 5000; i++ {
			counts := [32]int{}
			for j := 0; j < n; j++ {
				counts[rng.Intn(32)]++
			}
			for _, c := range counts {
				if c > 0 {
					p := float64(c) / float64(n)
					sum -= p * math.Log2(p)
				}
			}
		}
		if got, want := uniformEntropy(32, n), sum/5000; math.Abs(got-want) > 0.02 {
			t.Errorf("n=%d: closed form %.3f, sampled %.3f", n, got, want)
		}
	}
}

// FuzzScoreSubdomain feeds arbitrary text: names are outside data, so the scorer must
// neither panic nor return a value that would poison a mean.
func FuzzScoreSubdomain(f *testing.F) {
	for _, s := range []string{"www", "xn--n3h", "xn--", "xn--99999999", "a.b.c", "..", "é\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got := scoreSubdomain(s); math.IsNaN(got.bits) || math.IsInf(got.bits, 0) || math.IsNaN(got.entropy) || math.IsInf(got.entropy, 0) {
			t.Fatalf("%q scored %+v", s, got)
		}
		if runes, ok := decodePunycode(s); ok && len(runes) > utf8.RuneCountInString(s) {
			t.Fatalf("%q decoded to %d characters", s, len(runes))
		}
	})
}
