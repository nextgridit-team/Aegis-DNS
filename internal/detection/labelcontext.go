package detection

// Two kinds of ordinary name read as generated text because part of them is: a name keyed by
// a hash, and the name of a machine-made workload. This file recognises their form. The form
// alone excuses nothing, because a sender can copy it; the subdomain entropy detector combines
// it with how the names were answered and how many there are.

import "strings"

// labelShape is the form of one subdomain.
type labelShape uint8

const (
	// shapeOther is everything else, and is judged on its text alone.
	shapeOther labelShape = iota
	// shapeWorkload is a readable name with two short generated parts behind it.
	shapeWorkload
	// The digest shapes are one label of exactly the length a common digest encodes to.
	// Each length is its own shape: one service uses one digest.
	shapeHex32
	shapeHex40
	shapeHex56
	shapeBase26
	shapeBase32
	shapeBase52
	shapeCount
)

const (
	// workloadPart is the longest generated part of a workload name. Two of them carry
	// some ten bytes, which is what keeps the form of little use to a tunnel.
	workloadPart = 10
	// readableBits is the most evidence for generated text a part may show and still
	// read as a name.
	readableBits = 2
)

// shapeOf recognises the form of a lower-case subdomain without a trailing dot.
func shapeOf(sub string) labelShape {
	first, rest, _ := strings.Cut(sub, ".")
	if scoreSubdomain(rest).bits > readableBits {
		return shapeOther
	}
	if isWorkload(first) {
		return shapeWorkload
	}
	return digestShape(first)
}

// isWorkload reports whether a label is a readable name, a generated part and a second one,
// joined by hyphens.
func isWorkload(label string) bool {
	last := strings.LastIndexByte(label, '-')
	if last < 0 {
		return false
	}
	middle := strings.LastIndexByte(label[:last], '-')
	if middle < 0 {
		return false
	}
	name, parts := label[:middle], [2]string{label[middle+1 : last], label[last+1:]}
	for _, part := range parts {
		if len(part) < minSegment || len(part) > workloadPart {
			return false
		}
	}
	read := scoreSubdomain(name)
	return read.chars > 0 && read.bits <= readableBits
}

// hexDigests and base32Digests are the digest shapes by label length.
var (
	hexDigests    = map[int]labelShape{32: shapeHex32, 40: shapeHex40, 56: shapeHex56}
	base32Digests = map[int]labelShape{26: shapeBase26, 32: shapeBase32, 52: shapeBase52}
)

// digestShape recognises one unbroken label of a digest's length. A length neither encoding
// uses reads as shapeOther.
func digestShape(label string) labelShape {
	digests := hexDigests
	for i := range len(label) {
		sym := symbolIndex(label[i])
		if sym < 0 {
			return shapeOther
		}
		if sym >= 6 && sym < 26 {
			digests = base32Digests
		}
	}
	return digests[len(label)]
}
