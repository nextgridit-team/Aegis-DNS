package detection

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

var controlNames = []string{"alpha.example", "bravo.test", "charlie.example", "delta.test"}

// rotate builds n contacts of c1 every 200 seconds. pick gives the name of contact i.
func rotate(start time.Time, n int, pick func(i int) string) []Record {
	out := schedule("c1", "", start, n, every(200*time.Second))
	for i := range out {
		out[i].Name = pick(i)
	}
	return out
}

// uneven picks among the names so that none of them is regular by itself.
func uneven(names []string) func(i int) string {
	return func(i int) string { return names[(i*i/3+i/5)%len(names)] }
}

func TestARotatingBeaconRaisesAndExplainsItself(t *testing.T) {
	d := warmed()
	beats := rotate(entropyStart, 21, uneven(controlNames))
	if got := d.Observe(beats[:20], time.Time{}); len(got) != 0 {
		t.Fatalf("19 intervals raised %+v, the threshold is 20", got)
	}
	got := d.Observe(beats[20:], time.Time{})
	if len(got) != 1 {
		t.Fatalf("the twentieth interval raised %d candidates, want 1", len(got))
	}
	c, e := got[0], evidenceOf(got[0])
	if c.ClientID != "c1" || c.Domain != "" || c.Severity != "medium" || !c.FirstSeen.Equal(entropyStart) || !c.LastSeen.Equal(beats[20].At) {
		t.Fatalf("candidate %+v does not describe the rotation", c)
	}
	names := e["rotating_names"]
	if names.Value != 4 || len(names.Examples) != exampleLabels || !strings.HasSuffix(names.Examples[0], ".example") {
		t.Fatalf("evidence %+v, want four names and three of them quoted", names)
	}
	if e["interval_seconds"].Value != 200 || e["interval_samples"].Value != 20 || e["duration_seconds"].Value != 4000 || e["regular_percent"].Threshold != rotationRegularPercent {
		t.Fatalf("evidence %+v", c.Evidence)
	}
	if again := d.Observe(beats, time.Time{}); len(again) != 1 || evidenceOf(again[0])["interval_samples"].Value != 20 {
		t.Fatalf("a pass that ran again raised %+v, want the same 20 intervals", again)
	}
}

// TestARotationRaisesOnAMachineInUse mixes in names asked for once. They neither hide the
// schedule nor count towards its length.
func TestARotationRaisesOnAMachineInUse(t *testing.T) {
	d := warmed()
	for i, r := range rotate(entropyStart, 21, uneven(controlNames)) {
		once := r
		once.At, once.Name = r.At.Add(-70*time.Second), fmt.Sprintf("www.site%d.example", i)
		got := d.Observe([]Record{once, r}, time.Time{})
		if want := i / 20; len(got) != want {
			t.Fatalf("contact %d raised %d candidates, want %d", i+1, len(got), want)
		}
	}
}

func TestAnEstablishedRotationIsLow(t *testing.T) {
	if got := newBeacon().Observe(rotate(entropyStart, 40, uneven(controlNames)), time.Time{}); len(got) != 1 || got[0].Severity != "low" {
		t.Fatalf("names present since the detector started raised %+v, want one at low severity", got)
	}
}

// TestOrdinaryUseOfAFewNamesDoesNotRaise names, for each rule, the traffic it exists for. Each
// case would raise without its rule.
func TestOrdinaryUseOfAFewNamesDoesNotRaise(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	eight := make([]string, rotationNames)
	for i := range eight {
		eight[i] = fmt.Sprintf("%c.example", 'a'+i)
	}
	var together []Record // two of eight names at every beat, so no name is regular
	for _, r := range rotate(entropyStart, 60, func(int) string { return "" }) {
		pair := rng.Perm(len(eight))
		first, second := r, r
		first.Name, second.Name, second.At = eight[pair[0]], eight[pair[1]], r.At.Add(time.Second)
		together = append(together, first, second)
	}
	// A colleague takes up the name e after 19 contacts. All names together pass the 21
	// contacts that raise; without e the others do not.
	const order = "aebceadebcebdaecbeabdcad"
	shared := rotate(entropyStart, len(order), func(i int) string { return order[i:i+1] + ".example" })
	colleague := shared[18]
	colleague.ClientID, colleague.Name = "c2", "e.example"
	shared = slices.Insert(shared, 19, colleague)
	loose := rotate(entropyStart, 60, uneven(controlNames))
	for i := range loose { // every eighth contact is late: about 75% of intervals fit
		if i%8 == 7 {
			loose[i].At = loose[i].At.Add(90 * time.Second)
		}
	}
	oneSite := []string{"a.alpha.example", "b.alpha.example", "c.alpha.example", "d.alpha.example"}
	for name, batch := range map[string][]Record{
		"names asked for together":   together,
		"names a colleague takes up": shared,
		"names of one domain":        rotate(entropyStart, 60, uneven(oneSite)),
		"loose timing":               loose,
		"a short loop":               retimed(rotate(entropyStart, 60, uneven(controlNames)), 10*time.Second),
	} {
		for _, c := range warmed().Observe(batch, time.Time{}) {
			if c.Domain == "" {
				t.Errorf("%s raised %+v", name, c)
			}
		}
	}
}

// TestManyNamesAreNotARotation covers a monitor with a long list. It is read once every name has
// been asked for often enough to be recognised; until then the list looks shorter than it is.
func TestManyNamesAreNotARotation(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for names, want := range map[int]int{rotationNames: 1, rotationNames + 1: 0} {
		batch := rotate(entropyStart, 200, func(int) string { return fmt.Sprintf("%c.example", 'a'+rng.Intn(names)) })
		d := warmed()
		d.Observe(batch[:120], time.Time{})
		got := 0
		for _, c := range d.Observe(batch[120:], time.Time{}) {
			if c.Domain == "" {
				got++
			}
		}
		if got != want {
			t.Errorf("a schedule over %d names raised %d, want %d", names, got, want)
		}
	}
}

func retimed(batch []Record, step time.Duration) []Record {
	for i := range batch {
		batch[i].At = entropyStart.Add(time.Duration(i) * step)
	}
	return batch
}

// TestARegularNameIsNotARotation covers a service whose endpoints are each regular, and a
// beacon the single-name measure already names.
func TestARegularNameIsNotARotation(t *testing.T) {
	got := warmed().Observe(rotate(entropyStart, 80, func(i int) string { return controlNames[i%2] }), time.Time{})
	for _, c := range got {
		if c.Domain == "" {
			t.Fatalf("two names that are each regular raised a rotation: %+v", c)
		}
	}
	if len(got) != 2 {
		t.Fatalf("raised %d candidates, want one for each regular name", len(got))
	}
}

func TestSleepStartsTheRotationAgain(t *testing.T) {
	d := warmed()
	d.Observe(rotate(entropyStart, 19, uneven(controlNames)), time.Time{})
	if got := d.Observe(rotate(entropyStart.Add(8*time.Hour), 15, uneven(controlNames)), time.Time{}); len(got) != 0 {
		t.Fatalf("15 contacts after a night asleep raised %+v", got)
	}
}

func TestRotationStateIsBounded(t *testing.T) {
	d := newBeacon()
	for c := range 20 {
		batch := rotate(entropyStart, 300, func(i int) string { return fmt.Sprintf("own%d-%d.example", c, i%50) })
		for i := range batch {
			batch[i].ClientID = fmt.Sprintf("c%d", c)
		}
		d.Observe(batch, time.Time{})
	}
	if s := d.own.report(); s.Len != 8 || s.Cap != 8 || s.Evictions != 12 {
		t.Errorf("%+v, want 8 clients kept and 12 evicted", s)
	}
	for _, e := range d.own.entries {
		if len(e.value.contacts) != 80 {
			t.Fatalf("a client holds %d contacts, want 80", len(e.value.contacts))
		}
	}
	largest := DefaultBeaconConfig()
	largest.MinSamples = maxBeaconSamples
	big := NewBeacon(StateFactory{MaxClients: 4, MaxDomains: 64}, largest)
	if got := big.Observe(rotate(entropyStart, 400, uneven(controlNames)), time.Time{}); len(got) != 1 {
		t.Errorf("the largest history raised %d candidates, want 1", len(got))
	}
}

// BenchmarkRotationPerName is the cost of one contact with a full history of a client's own
// names, which is the longest path.
func BenchmarkRotationPerName(b *testing.B) {
	d, batch := newBeacon(), rotate(entropyStart, 4096, uneven(controlNames))
	d.Observe(batch[:200], time.Time{})
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		one := batch[i%4096 : i%4096+1]
		one[0].At = entropyStart.Add(time.Duration(200+i) * 200 * time.Second)
		d.Observe(one, time.Time{})
	}
}
