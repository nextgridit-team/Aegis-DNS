package detection

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// after asks for one domain some minutes after each of the hours of the twelfth day.
func after(domain string, minutes int, hours ...int) []Record {
	out := calls("s1", domain, 11, hours...)
	for i := range out {
		out[i].At = out[i].At.Add(time.Duration(minutes) * time.Minute)
	}
	return out
}

// on is the subject line of domains of the machine s1.
func on(domains ...string) (line string) {
	for i, d := range domains {
		if i > 0 {
			line += ", "
		}
		line += "s1 " + d + ".example"
	}
	return line
}

func last(c Candidate) Evidence { return c.Evidence[len(c.Evidence)-1] }

// TestAServiceIsOneFinding pins the finding and what it says about the other domains.
func TestAServiceIsOneFinding(t *testing.T) {
	found := watch(newDestination(), inOrder(machine("s1", 13),
		after("api.a.example.", 0, 8, 9, 10, 11, 12), after("b.example.", 3, 8, 9, 10, 11, 12), after("c.example.", 5, 8, 9)))
	if got := subjects(found); got != on("a") {
		t.Fatalf("raised %q", got)
	}
	want := Evidence{Metric: "new_domains_together", Value: 3, Threshold: 2, Comparator: ">=", Examples: []string{"b.example", "c.example"}}
	if got := last(found[on("a")]); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("evidence %v, want %v", got, want)
	}
}

// TestWhichDomainsRaise pins what counts as one group and who speaks for it.
func TestWhichDomainsRaise(t *testing.T) {
	for name, tc := range map[string]struct {
		recs []Record
		want string
	}{
		"begun sixteen minutes later": {inOrder(after("a.example.", 0, 8, 9, 10, 11), after("b.example.", 16, 8, 9, 10, 11)), on("a", "b")},
		"begun fifteen minutes later": {inOrder(after("a.example.", 0, 8, 9, 10, 11), after("b.example.", 15, 8, 9, 10, 11)), on("a")},
		"each ten minutes after another": {inOrder(after("a.example.", 0, 8, 9, 10, 11), after("b.example.", 10, 8, 9, 10, 11),
			after("c.example.", 20, 8, 9, 10, 11)), on("a", "c")},
		"the first one asked for once": {inOrder(after("a.example.", 0, 8), after("b.example.", 3, 8, 9, 10, 11), after("c.example.", 5, 8, 9, 10, 11)), on("b")},
		"in another order in the last hour": {inOrder(after("a.example.", 0, 8, 9, 10), after("a.example.", 9, 11),
			after("b.example.", 3, 8, 9, 10, 11)), on("a")},
		"the first one stops an hour short": {inOrder(after("a.example.", 0, 8, 9, 10), after("b.example.", 3, 8, 9, 10, 11, 12)), on("b")},
		"the first one stops for a day": {inOrder(after("a.example.", 0, 8, 9, 10, 11),
			after("b.example.", 3, 8, 9, 10, 11, 32, 33, 34, 36)), on("a", "b")},
		"the first one becomes popular": {inOrder(after("a.example.", 0, 8, 9, 10, 11), after("b.example.", 3, 8, 9, 10, 11, 13),
			calls("c2", "a.example.", 11, 12), calls("c3", "a.example.", 11, 12)), on("a", "b")},
	} {
		if got := subjects(watch(newDestination(), inOrder(machine("s1", 14), tc.recs))); got != tc.want {
			t.Errorf("%s: raised %q, want %q", name, got, tc.want)
		}
	}
}

// TestAnotherClientIsNotInTheGroup pins that only the client's own domains count.
func TestAnotherClientIsNotInTheGroup(t *testing.T) {
	found := watch(newDestination(), inOrder(machine("s1", 13), machine("s2", 13),
		after("a.example.", 0, 8, 9, 10, 11), calls("s2", "b.example.", 11, 8, 9, 10, 11)))
	if got := subjects(found); got != "s1 a.example, s2 b.example" {
		t.Errorf("raised %q", got)
	}
}

// TestAGroupIsTheSameAfterARestartAndInAnyPass pins the subject, which is what repeats merge by
// and what a mark covers.
func TestAGroupIsTheSameAfterARestartAndInAnyPass(t *testing.T) {
	hours := []int{8, 9, 10, 11, 12, 20, 21, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42}
	recs := inOrder(machine("s1", 14), after("a.example.", 4, hours[1:]...), after("a.example.", 0, 8), after("b.example.", 2, hours...), after("c.example.", 3, hours...))
	for _, size := range []int{1, 7, 500} {
		d, got := newDestination(), map[string]Candidate{}
		stored := map[string][]byte{}
		for i, batch := range slices.Collect(slices.Chunk(recs, size)) {
			for _, c := range d.Observe(batch, time.Time{}) {
				got[c.ClientID+" "+c.Domain] = c
			}
			if at := batch[len(batch)-1].At; size == 7 && i%3 == 0 {
				d = restarted(d, stored)
				d.Observe(slices.DeleteFunc(slices.Clone(recs[:(i+1)*size]), func(r Record) bool { return r.At.Before(at.Add(-day)) }), time.Time{})
			}
		}
		if subjects(got) != on("a") {
			t.Errorf("passes of %d: raised %q", size, subjects(got))
		}
	}
}

// TestADetectorSupportsAGroupByAnyDomain pins that agreement on a domain that has no finding of
// its own is not lost, and that a detector counts once.
func TestADetectorSupportsAGroupByAnyDomain(t *testing.T) {
	d := newDestination()
	own := watch(d, inOrder(machine("s1", 12), after("a.example.", 0, 8, 9, 10, 11), after("b.example.", 3, 8, 9, 10, 11),
		after("c.example.", 4, 8, 9, 10, 11), after("late.example.", 40, 8)))[on("a")]
	own.Detector = destinationName
	other := func(domain string) Candidate {
		return Candidate{Detector: "beacon.fixed_interval", ClientID: "s1", Domain: domain, Severity: "low", Confidence: "low"}
	}
	raised := []Candidate{own, other("b.example"), other("c.example")}
	d.Enrich(raised)
	if got := last(raised[0]); got.Metric != "agreeing_detectors" || got.Value != 1 || raised[0].Confidence != "medium" {
		t.Errorf("confidence %s, evidence %+v", raised[0].Confidence, got)
	}
	raised = []Candidate{own, other("late.example")}
	d.Enrich(raised)
	if raised[0].Confidence != "low" {
		t.Error("a domain that began later supports the group")
	}
}

// TestTheDomainsOfAClientAreBounded pins the cap, the counter, and that the domains in use stay.
func TestTheDomainsOfAClientAreBounded(t *testing.T) {
	d := newDestination()
	recs := inOrder(machine("s1", 13), after("a.example.", 0, 8, 9, 10, 11), after("b.example.", 3, 8, 9, 10, 11))
	for i := range 60 {
		recs = append(recs, visit("s1", fmt.Sprintf("n%d.example.", i), moment(11, 8).Add(5*time.Minute+time.Duration(i)*2*time.Minute)))
	}
	found := watch(d, inOrder(recs))
	if _, a := found[on("a")]; !a || found[on("b")].Domain != "" {
		t.Errorf("raised %q", subjects(found))
	}
	if n := len(d.recent.At(stableHash("s1")).started); n != groupKept {
		t.Errorf("%d domains kept, want %d", n, groupKept)
	}
	for _, s := range d.Structures() {
		if s.Name == "client_periods" && s.Drops != 62-groupKept {
			t.Errorf("%d drops reported, want %d", s.Drops, 62-groupKept)
		}
	}
}

// TestAGroupQuotesTheDomainsInUse pins that the evidence quotes a bounded number of domains and
// leaves out those nobody asked for during a day.
func TestAGroupQuotesTheDomainsInUse(t *testing.T) {
	recs := inOrder(machine("s1", 14), after("a.example.", 0, 8, 9, 10, 11, 30, 31, 32, 33), after("once.example.", 1, 8))
	if got := last(watch(newDestination(), recs)[on("a")]); got.Metric != "new_domains_before" {
		t.Errorf("a day later the evidence is %+v", got)
	}
	recs = inOrder(machine("s1", 13), after("a.example.", 0, 8, 9, 10, 11), after("once.example.", 1, 8))
	for i := range 13 {
		recs = append(recs, after(fmt.Sprintf("n%d.example.", i), 2, 8, 9, 10, 11)...)
	}
	got := last(watch(newDestination(), inOrder(recs))[on("a")])
	if got.Value != 15 || len(got.Examples) != groupExamples {
		t.Errorf("evidence %+v", got)
	}
}
