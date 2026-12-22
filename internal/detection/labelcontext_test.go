package detection

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

const hexAlphabet = "0123456789abcdef"

func TestShapeOf(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	random := func(n int) string { return "g7" + randomText(rng, base32Alphabet, n-2) }
	hash := func(n int) string { return randomText(rng, hexAlphabet, n) }
	for sub, want := range map[string]labelShape{
		"checkout-7d9f8b6c5-x2k4q.prod":          shapeWorkload,
		"billing-worker-7d9f8b6c5-x2k4q":         shapeWorkload,
		"nightly-report-29700001-x2k4q.jobs":     shapeWorkload,
		"checkout-x2k4q":                         shapeOther, // one part
		"7d9f8b6c5-x2k4q":                        shapeOther, // no name
		"q7zk3x9wv2-7d9f8b6c5-x2k4q":             shapeOther, // a name that is not readable
		"checkout-7d9f8b6c5zz-x2k4q":             shapeOther, // a part that carries more
		"checkout-7d9f8b6c5-x2k4q." + random(40): shapeOther, // a payload further along
		hash(32):                                 shapeHex32,
		hash(40) + "._email.lists":               shapeHex40,
		hash(56):                                 shapeHex56,
		random(26):                               shapeBase26,
		random(32) + ".zone":                     shapeBase32,
		random(52):                               shapeBase52,
		random(40):                               shapeOther, // a digest length, but only for hexadecimal
		hash(48):                                 shapeOther,
		random(32) + "." + random(32):            shapeOther,
		"image-" + random(32):                    shapeOther,
		"summer-garden":                          shapeOther,
	} {
		if got := shapeOf(sub); got != want {
			t.Errorf("%s has shape %d, want %d", sub, got, want)
		}
	}
}

// hashLookups builds one client's queries for n digest-length names. answer gives the response
// code of query i.
func hashLookups(seed int64, length, n int, answer func(i int) int) []Record {
	rng := rand.New(rand.NewSource(seed))
	subs := make([]string, n)
	for i := range subs {
		subs[i] = randomText(rng, hexAlphabet, length)
	}
	out := asks("c1", subs, entropyStart, time.Minute)
	for i := range out {
		out[i].Action, out[i].Rcode = actionAllow, answer(i)
	}
	return out
}

func workloadNames(seed int64, n int) []string {
	rng := rand.New(rand.NewSource(seed))
	out := make([]string, 0, n)
	for len(out) < n {
		s := fmt.Sprintf("frontend-%s-%s.prod", randomText(rng, hexAlphabet, 9), randomText(rng, base32Alphabet, 5))
		if scoreSubdomain(s).bits >= 6 && scoreSubdomain(s).entropy >= entropyMinRatio {
			out = append(out, s)
		}
	}
	return out
}

// listed answers as a lookup service does: mostly negative, every tenth positive.
func listed(i int) int {
	if i%10 == 0 {
		return rcodeSuccess
	}
	return rcodeNXDomain
}

func TestExplainedLabelsNeedAFullHistory(t *testing.T) {
	workloads := asks("c1", workloadNames(1, 100), entropyStart, time.Minute)
	for name, tc := range map[string]struct {
		batch   []Record
		metrics []string
	}{
		"hash lookups":   {hashLookups(1, 40, 100, listed), []string{"context_hash_lookup_labels", "context_hash_lookup_negative_percent"}},
		"workload names": {workloads, []string{"context_workload_name_labels"}},
	} {
		d := newEntropy()
		kept := 0
		for _, r := range tc.batch {
			got := d.Observe([]Record{r}, time.Time{})
			h := d.pairs.At(pairKey("c1", "example.com"))
			if h == nil {
				continue
			}
			kept = len(h.labels)
			if kept < 64 {
				if len(got) != 0 {
					t.Fatalf("%s: %d labels raised %+v, want none before 64", name, kept, got)
				}
				continue
			}
			if len(got) != 1 {
				t.Fatalf("%s: a full history raised %d candidates, want 1", name, len(got))
			}
			c, e := got[0], evidenceOf(got[0])
			if c.Severity != "low" || c.Confidence != "low" || e["distinct_labels"].Threshold != 64 || len(e["distinct_labels"].Examples) != exampleLabels {
				t.Fatalf("%s: candidate %+v does not show the higher threshold at low severity", name, c)
			}
			for _, m := range tc.metrics {
				if e[m].Value < e[m].Threshold || e[m].Threshold == 0 {
					t.Fatalf("%s: evidence %+v does not state %s", name, c.Evidence, m)
				}
			}
			break
		}
		if kept < 64 {
			t.Fatalf("%s: only %d labels counted, the case proves nothing", name, kept)
		}
	}
}

// TestDigestLengthAloneExcusesNothing pins what a tunnel with digest-length chunks would have
// to change. Every case raises at the ordinary threshold.
func TestDigestLengthAloneExcusesNothing(t *testing.T) {
	every := func(rcode int) func(int) int { return func(int) int { return rcode } }
	for name, batch := range map[string][]Record{
		"every answer negative":        hashLookups(1, 40, 20, every(rcodeNXDomain)),
		"every answer positive":        hashLookups(1, 40, 20, every(rcodeSuccess)),
		"one answer in three positive": hashLookups(1, 40, 21, func(i int) int { return []int{rcodeSuccess, rcodeNXDomain, rcodeNXDomain}[i%3] }),
		"failures are not negative":    hashLookups(1, 40, 20, func(i int) int { return []int{rcodeSuccess, 2}[min(i, 1)] }),
		"not a digest length":          hashLookups(1, 44, 20, listed),
	} {
		if got := newEntropy().Observe(batch, time.Time{}); len(got) != 1 || evidenceOf(got[0])["distinct_labels"].Threshold != 16 {
			t.Errorf("%s: raised %+v, want one at the ordinary threshold", name, got)
		}
	}
	refused := hashLookups(1, 40, 20, listed)
	for i := range refused {
		if refused[i].Rcode == rcodeNXDomain {
			refused[i].Action = "nxdomain"
		}
	}
	if got := newEntropy().Observe(refused, time.Time{}); len(got) != 1 {
		t.Errorf("negative answers made up by local policy excused %d candidates, want 1", len(got))
	}
}

// TestAPayloadAmongOrdinaryNamesStillRaises covers hiding a tunnel in explained traffic under
// the same domain. The finding describes the payload, not the names around it.
func TestAPayloadAmongOrdinaryNamesStillRaises(t *testing.T) {
	for name, around := range map[string][]Record{
		"workload names": asks("c1", workloadNames(1, 20), entropyStart, time.Minute),
		"hash lookups":   hashLookups(2, 40, 20, listed),
	} {
		d := newEntropy()
		if got := d.Observe(around, time.Time{}); len(got) != 0 {
			t.Fatalf("%s alone raised %+v", name, got)
		}
		subs := payloads(3, 16)
		got := d.Observe(asks("c1", subs, entropyStart.Add(30*time.Minute), time.Minute), time.Time{})
		if len(got) != 1 {
			t.Fatalf("a payload among %s raised %d candidates, want 1", name, len(got))
		}
		e := evidenceOf(got[0])["distinct_labels"]
		if e.Value != 16 || strings.Join(e.Examples, " ") != strings.Join(subs[13:], " ") {
			t.Errorf("among %s the finding shows %+v, want the 16 payload labels", name, e)
		}
	}
}
