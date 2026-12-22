package corpus

import (
	"reflect"
	"testing"
)

// TestTheChallengeSplitIsReproducibleAndSeparate pins what makes the split usable: one seed
// gives the same records, and no client is shared with the splits thresholds are tuned on.
func TestTheChallengeSplitIsReproducibleAndSeparate(t *testing.T) {
	a, b := Generate(7), Generate(7)
	if !reflect.DeepEqual(a.Challenge, b.Challenge) {
		t.Fatal("two corpora from one seed have different challenge clients")
	}
	seen := map[string]bool{}
	for _, split := range [][]Client{a.Tuning, a.HeldOut} {
		for _, cl := range split {
			seen[cl.ID] = true
		}
	}
	for _, cl := range a.Challenge {
		if seen[cl.ID] {
			t.Fatalf("client %s appears twice in the corpus", cl.ID)
		}
		seen[cl.ID] = true
	}
}

// TestEveryChallengeBehaviourIsLabelledAndEmits pins the bookkeeping a score reads.
func TestEveryChallengeBehaviourIsLabelledAndEmits(t *testing.T) {
	counts := map[string]int{}
	for _, cl := range Generate(7).Challenge {
		counts[cl.Behaviour]++
		for _, b := range challengeBehaviours {
			if b.name == cl.Behaviour && b.attack != cl.Attack {
				t.Fatalf("%s client %s is labelled attack=%v", b.name, cl.ID, cl.Attack)
			}
		}
		if len(cl.Records) == 0 {
			t.Fatalf("%s client %s has no records", cl.Behaviour, cl.ID)
		}
		for _, r := range cl.Records {
			if r.Name == "" {
				t.Fatalf("%s client %s has an empty name", cl.Behaviour, cl.ID)
			}
		}
	}
	if len(counts) != len(challengeBehaviours) {
		t.Fatalf("%d behaviours emitted, want %d", len(counts), len(challengeBehaviours))
	}
}
