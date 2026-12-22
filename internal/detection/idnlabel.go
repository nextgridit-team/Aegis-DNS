package detection

// Internationalized labels. In wire form (xn--) an ordinary word in another script looks
// like random ASCII, so it is decoded before it is scored. The prefix alone proves nothing —
// anyone can put it in front of a payload — so a label is only treated as readable when it
// decodes and its letters belong to one script. Roughly a third of random base32 labels
// still pass that as East Asian text; the rest are scored, and a tunnel sends many.

import (
	"slices"
	"strings"
	"unicode"
)

const idnPrefix = "xn--"

// readableIDN returns the ASCII remainder of an internationalized label with every other
// character replaced by a separator, and whether the label really is one. A label that does
// not decode, or mixes scripts the way decoded random text does, is not: the caller then
// scores the wire form.
func readableIDN(label string) (string, bool) {
	encoded, ok := strings.CutPrefix(label, idnPrefix)
	if !ok {
		return "", false
	}
	runes, ok := decodePunycode(encoded)
	if !ok || !oneScript(runes) {
		return "", false
	}
	var b strings.Builder
	for _, r := range runes {
		if r >= unicode.MaxASCII {
			r = '-'
		}
		b.WriteRune(r)
	}
	return b.String(), true
}

// eastAsian scripts are written together in one word, so they count as one.
var eastAsian = []*unicode.RangeTable{unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul, unicode.Bopomofo}

// oneScript reports whether every non-ASCII letter comes from one script and nothing is
// unassigned or unprintable.
func oneScript(runes []rune) bool {
	var script []*unicode.RangeTable
	for _, r := range runes {
		if r < unicode.MaxASCII {
			continue
		}
		if !unicode.IsGraphic(r) {
			return false
		}
		if !unicode.IsLetter(r) || unicode.Is(unicode.Common, r) {
			continue
		}
		if script == nil {
			script = scriptOf(r)
		}
		if !unicode.In(r, script...) {
			return false
		}
	}
	return true
}

// scriptOf finds the script holding r. Every assigned letter is in exactly one, so the map's
// iteration order does not matter.
func scriptOf(r rune) []*unicode.RangeTable {
	if unicode.In(r, eastAsian...) {
		return eastAsian
	}
	for _, table := range unicode.Scripts {
		if unicode.Is(table, r) {
			return []*unicode.RangeTable{table}
		}
	}
	return []*unicode.RangeTable{}
}

// Punycode parameters, RFC 3492 section 5.
const (
	punyBase, punyTMin, punyTMax  = 36, 1, 26
	punySkew, punyDamp            = 38, 700
	punyInitialBias, punyInitialN = 72, 128
	punyMaxDelta                  = 1 << 30
)

// decodePunycode decodes the part after the prefix (RFC 3492 section 6.2). It is bounded by
// the label: every output character consumes at least one input character.
func decodePunycode(s string) ([]rune, bool) {
	var out []rune
	if i := strings.LastIndexByte(s, '-'); i > 0 {
		out = []rune(s[:i])
		s = s[i+1:]
	}
	if s == "" {
		return nil, false
	}
	n, i, bias := punyInitialN, 0, punyInitialBias
	for s != "" {
		delta, used, ok := punyInteger(s, bias)
		if !ok {
			return nil, false
		}
		s = s[used:]
		size := len(out) + 1
		bias = punyAdapt(delta, size, i == 0)
		i += delta
		n += i / size
		i %= size
		if n > unicode.MaxRune {
			return nil, false
		}
		out = slices.Insert(out, i, rune(n)) // #nosec G115 -- n is at most unicode.MaxRune, checked above
		i++
	}
	return out, true
}

// punyInteger reads one variable-length integer and reports how many characters it took.
func punyInteger(s string, bias int) (value, used int, ok bool) {
	weight := 1
	for used < len(s) {
		sym := symbolIndex(s[used])
		if sym < 0 {
			return 0, 0, false
		}
		used++
		value += sym * weight
		if value > punyMaxDelta {
			return 0, 0, false
		}
		threshold := min(max(used*punyBase-bias, punyTMin), punyTMax)
		if sym < threshold {
			return value, used, true
		}
		weight *= punyBase - threshold
		if weight > punyMaxDelta {
			return 0, 0, false
		}
	}
	return 0, 0, false // the label ended inside an integer
}

// punyAdapt is the bias adaptation of RFC 3492 section 6.1.
func punyAdapt(delta, size int, first bool) int { //nolint:revive // the flag is the RFC's own parameter
	if first {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / size
	k := 0
	for delta > (punyBase-punyTMin)*punyTMax/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (punyBase-punyTMin+1)*delta/(delta+punySkew)
}
