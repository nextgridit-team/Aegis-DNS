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
// Every split is scored with fresh detector instances, because a detector
// keeps state: scoring the held-out set through a detector that had already
// consumed the tuning set would measure the concatenation, not the split.
// RunAll therefore takes the registry function, not a slice of instances,
// and calls it once per split.
package eval

import (
	"sort"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/test/detection/corpus"
)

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
	// Subjects is how many client and domain pairs the candidates name. Repeats about one pair
	// merge into one live finding, so this is close to what an operator has to answer.
	Subjects int `json:"subjects"`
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
	// Behaviours breaks the same hits down by the behaviour that generated the
	// client, sorted by name. A detector built for one behaviour is expected to
	// leave the others alone, and a split-wide recall cannot show that.
	Behaviours []BehaviourScore `json:"behaviours"`
}

// BehaviourScore is how many of one behaviour's clients a detector named.
type BehaviourScore struct {
	Name    string `json:"name"`
	Attack  bool   `json:"attack"`
	Named   int    `json:"named"`
	Clients int    `json:"clients"`
	// Subjects is how many client and domain pairs were named.
	Subjects int `json:"subjects"`
}

// Run scores one detector over one split. batchSize is how many records each
// Observe call receives at most; the runtime's default batch is a sensible choice.
// The pass time handed to the detector is the batch's newest record: the
// detector sees each batch as one pass that just happened, which is the
// runtime's shape.
func Run(c *corpus.Corpus, split corpus.Split, d detection.Detector, batchSize int) Score {
	return score(c, split, c.Records(split), d, batchSize)
}

// score is Run over records already put in order, which costs more than most detectors do.
func score(c *corpus.Corpus, split corpus.Split, recs []detection.Record, d detection.Detector, batchSize int) Score {
	attack, benign := labelSets(c.Split(split))
	desc := d.Describe()
	s := Score{
		Detector:      desc.Name,
		Version:       desc.Version,
		WindowSeconds: int(desc.Window / time.Second),
		Split:         string(split),
	}
	counted := &subjects{Detector: d, byClient: map[string]int{}, seen: map[[2]string]bool{}}
	s.TruePositiveClients, s.FalsePositiveClients, s.Candidates = feed(counted, recs, batchSize, attack, benign)
	s.Subjects = len(counted.seen)
	s.TruePositives = len(s.TruePositiveClients)
	s.FalsePositives = len(s.FalsePositiveClients)
	for id := range attack {
		if !contains(s.TruePositiveClients, id) {
			s.FalseNegatives++
		}
	}
	s.Precision = ratio(s.TruePositives, s.TruePositives+s.FalsePositives)
	s.Recall = ratio(s.TruePositives, s.TruePositives+s.FalseNegatives)
	s.Behaviours = byBehaviour(c.Split(split), append(append([]string{}, s.TruePositiveClients...), s.FalsePositiveClients...), counted.byClient)
	return s
}

// subjects passes a detector's candidates on and counts the client and domain pairs they name.
type subjects struct {
	detection.Detector
	byClient map[string]int
	seen     map[[2]string]bool
}

func (s *subjects) Observe(batch []detection.Record, now time.Time) []detection.Candidate {
	out := s.Detector.Observe(batch, now)
	for _, c := range out {
		if pair := [2]string{c.ClientID, c.Domain}; !s.seen[pair] {
			s.seen[pair] = true
			s.byClient[c.ClientID]++
		}
	}
	return out
}

// byBehaviour counts the named clients of each behaviour in one split.
func byBehaviour(clients []corpus.Client, named []string, subjects map[string]int) []BehaviourScore {
	index := map[string]int{}
	out := []BehaviourScore{}
	for _, cl := range clients {
		i, ok := index[cl.Behaviour]
		if !ok {
			i = len(out)
			index[cl.Behaviour] = i
			out = append(out, BehaviourScore{Name: cl.Behaviour, Attack: cl.Attack})
		}
		out[i].Clients++
		out[i].Subjects += subjects[cl.ID]
		if contains(named, cl.ID) {
			out[i].Named++
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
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
// ordered batches of at most batchSize records and passSpan, one pass time per
// batch — the batch's newest record — and labels each candidate by the client it names. It
// returns the attack and benign clients that were named (once each), plus
// the raw candidate count.
func feed(d detection.Detector, recs []detection.Record, batchSize int, attack, benign map[string]bool) (truePositives, falsePositives []string, candidates int) {
	if batchSize < 1 {
		batchSize = 1
	}
	for len(recs) > 0 {
		n := passLen(recs, batchSize)
		batch := recs[:n]
		recs = recs[n:]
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

// passSpan is the longest time one pass covers. The runtime reads new rows every minute, so one
// pass never holds a night and the morning after it; in a sparse split, batchSize alone would
// put a day or more into one.
const passSpan = time.Hour

// passLen returns how many of the ordered records the next pass takes: at most batchSize, and
// none more than passSpan after the first.
func passLen(recs []detection.Record, batchSize int) int {
	recs = recs[:min(batchSize, len(recs))]
	end := recs[0].At.Add(passSpan)
	return sort.Search(len(recs), func(i int) bool { return recs[i].At.After(end) })
}

// Splits is the order results are reported in: the split thresholds are tuned
// on, the split that confirms them, the unseen shapes, then the clients with weeks of history.
func Splits() []corpus.Split {
	return []corpus.Split{corpus.Tuning, corpus.HeldOut, corpus.Challenge, corpus.History}
}

// RunAll scores every detector over every split, one row per detector per
// split, in split order then detector order. It calls detectors once per split,
// so no state crosses from one split to the next. The detectors read the same records, as
// they do in the runtime.
func RunAll(c *corpus.Corpus, detectors func() []detection.Detector, batchSize int) []Score {
	// out starts non-nil so the machine-readable output is an empty array,
	// not null, when no detector is registered yet: the first registered
	// detector changes the array's length, never its JSON type.
	out := []Score{}
	for _, split := range Splits() {
		recs := c.Records(split)
		for _, d := range detectors() {
			out = append(out, score(c, split, recs, d, batchSize))
		}
	}
	return out
}

// RunSeeds scores the detectors over n corpora, from the given seed upward, and
// adds the results up per detector and split. One seed is one draw: a behaviour
// close to a threshold can pass it by luck, and the total shows how often. The
// client lists are left out, because ids repeat from one corpus to the next.
func RunSeeds(seed int64, n int, detectors func() []detection.Detector, batchSize int) []Score {
	total := []Score{}
	for i := 0; i < n; i++ {
		scores := RunAll(corpus.Generate(seed+int64(i)), detectors, batchSize)
		if i == 0 {
			total = scores
			for j := range total {
				total[j].TruePositiveClients, total[j].FalsePositiveClients = []string{}, []string{}
			}
			continue
		}
		for j, s := range scores {
			total[j].add(s)
		}
	}
	return total
}

// add sums another corpus's result for the same detector and split into s.
func (s *Score) add(o Score) {
	s.TruePositives += o.TruePositives
	s.FalsePositives += o.FalsePositives
	s.FalseNegatives += o.FalseNegatives
	s.Candidates += o.Candidates
	s.Subjects += o.Subjects
	s.Precision = ratio(s.TruePositives, s.TruePositives+s.FalsePositives)
	s.Recall = ratio(s.TruePositives, s.TruePositives+s.FalseNegatives)
	for i, b := range o.Behaviours {
		s.Behaviours[i].Named += b.Named
		s.Behaviours[i].Clients += b.Clients
		s.Behaviours[i].Subjects += b.Subjects
	}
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
