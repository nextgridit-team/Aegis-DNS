// Package eval scores detectors against the labelled synthetic corpus.
//
// Scoring is the whole discipline of the harness: feed one split's records
// through a detector the way the runtime would — ordered batches, one pass
// time per batch — collect the candidates it raises, and label each by the
// client it is about. A candidate about an attack client is a true positive;
// a candidate about a benign client is a false positive; an attack client no
// candidate names is a false negative. Hits are counted per client, not per
// candidate: a detector that raises fifty candidates about one client has
// found that client once, and a score that counted candidates would reward
// verbosity instead of detection.
//
// The two splits are scored with fresh detector instances, because a
// detector keeps state: scoring the held-out set through a detector that had
// already consumed the tuning set would measure the concatenation, not the
// split. Callers pass one instance set per Score call; the command calls
// Detectors once per split for exactly this reason.
package eval

import (
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/test/detection/corpus"
)

// Detectors returns fresh instances of the detectors under evaluation, one
// call per split. It returns none today: the harness ships ahead of its
// first tenant, so the runtime in main registers no detectors yet. A
// detector's change adds its instance here — that addition is what opts a
// detector into measurement, and it happens in the same change that adds
// the detector, so a detector can never silently drift from the corpus it
// was tuned on.
//
// Instances returned here must be freshly constructed, never shared: the
// scorer relies on a clean instance per split. A detector that cannot be
// constructed statelessly should construct its config here and return one
// instance per call.
func Detectors() []detection.Detector {
	return nil
}

// Score is one detector's result on one split.
type Score struct {
	// Detector, Version and WindowSeconds name the judged code, from the
	// detector's own descriptor.
	Detector      string `json:"detector"`
	Version       string `json:"version"`
	WindowSeconds int    `json:"window_seconds"`
	// Split is the corpus split this score was measured on.
	Split string `json:"split"`
	// TruePositives is how many attack clients a candidate named.
	TruePositives int `json:"true_positives"`
	// FalsePositives is how many benign clients a candidate named.
	FalsePositives int `json:"false_positives"`
	// FalseNegatives is how many attack clients no candidate named.
	FalseNegatives int `json:"false_negatives"`
	// Candidates is the raw candidate count, before per-client collapsing.
	Candidates int `json:"candidates"`
	// Precision is TruePositives / (TruePositives + FalsePositives), or 1
	// when the detector fired on nobody: a detector that keeps quiet is not
	// imprecise, it is silent, and recall says so.
	Precision float64 `json:"precision"`
	// Recall is TruePositives / (TruePositives + FalseNegatives), or 1
	// when the split has no attack clients.
	Recall float64 `json:"recall"`
	// TruePositiveClients and FalsePositiveClients name the hit clients, so
	// a report can say which benign look-alike fooled the detector.
	TruePositiveClients  []string `json:"true_positive_clients"`
	FalsePositiveClients []string `json:"false_positive_clients"`
}

// Run scores one detector over one split. batchSize is how many records each
// Observe call receives; the runtime's default batch is a sensible choice.
// The pass time handed to the detector is the batch's newest record: the
// detector sees each batch as one pass that just happened, which is the
// runtime's shape.
func Run(c *corpus.Corpus, split corpus.Split, d detection.Detector, batchSize int) Score {
	attack, benign := labelSets(c.Split(split))

	recs := c.Records(split)
	desc := d.Describe()
	s := Score{
		Detector:      desc.Name,
		Version:       desc.Version,
		WindowSeconds: int(desc.Window / time.Second),
		Split:         string(split),
	}
	s.TruePositiveClients, s.FalsePositiveClients, s.Candidates = feed(d, recs, batchSize, attack, benign)
	s.TruePositives = len(s.TruePositiveClients)
	s.FalsePositives = len(s.FalsePositiveClients)
	for id := range attack {
		if !contains(s.TruePositiveClients, id) {
			s.FalseNegatives++
		}
	}
	s.Precision = ratio(s.TruePositives, s.TruePositives+s.FalsePositives)
	s.Recall = ratio(s.TruePositives, s.TruePositives+s.FalseNegatives)
	return s
}

// labelSets splits one corpus split's clients into its attack and benign id
// sets: the truth a candidate is scored against.
func labelSets(clients []corpus.Client) (attack, benign map[string]bool) {
	attack, benign = make(map[string]bool, len(clients)), make(map[string]bool, len(clients))
	for _, cl := range clients {
		if cl.Attack {
			attack[cl.ID] = true
		} else {
			benign[cl.ID] = true
		}
	}
	return attack, benign
}

// feed hands one split's records to one detector the way the runtime would:
// ordered batches of batchSize records, one pass time per batch — the batch's
// newest record — and labels each candidate by the client it names. It
// returns the attack and benign clients that were named (once each), plus
// the raw candidate count.
func feed(d detection.Detector, recs []detection.Record, batchSize int, attack, benign map[string]bool) (truePositives, falsePositives []string, candidates int) {
	if batchSize < 1 {
		batchSize = 1
	}
	for start := 0; start < len(recs); start += batchSize {
		end := start + batchSize
		if end > len(recs) {
			end = len(recs)
		}
		batch := recs[start:end]
		now := batch[len(batch)-1].At
		for _, cand := range d.Observe(batch, now) {
			candidates++
			if attack[cand.ClientID] {
				truePositives = appendOnce(truePositives, cand.ClientID)
			}
			if benign[cand.ClientID] {
				falsePositives = appendOnce(falsePositives, cand.ClientID)
			}
		}
	}
	return truePositives, falsePositives, candidates
}

// RunAll scores every detector over both splits, one fresh row per detector
// per split, in split order then detector order.
func RunAll(c *corpus.Corpus, detectors []detection.Detector, batchSize int) []Score {
	// out starts non-nil so the machine-readable output is an empty array,
	// not null, when no detector is registered yet: the first registered
	// detector changes the array's length, never its JSON type.
	out := []Score{}
	for _, split := range []corpus.Split{corpus.Tuning, corpus.HeldOut} {
		for _, d := range detectors {
			out = append(out, Run(c, split, d, batchSize))
		}
	}
	return out
}

func appendOnce(dst []string, id string) []string {
	if contains(dst, id) {
		return dst
	}
	return append(dst, id)
}

func contains(list []string, id string) bool {
	for _, s := range list {
		if s == id {
			return true
		}
	}
	return false
}

// ratio computes hit/total with the empty-total convention: nothing
// measured, nothing claimed.
func ratio(hit, total int) float64 {
	if total == 0 {
		return 1
	}
	return float64(hit) / float64(total)
}
