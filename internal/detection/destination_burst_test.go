package detection

import (
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// list asks for n domains nobody asked for before, one after another at a fixed distance.
func list(client string, from time.Time, n int, apart time.Duration) []Record {
	var out []Record
	for i := range n {
		at := from.Add(time.Duration(i) * apart)
		out = append(out, visit(client, fmt.Sprintf("www.%s-%d-%d.example.", client, at.Unix(), i), at))
	}
	return out
}

// TestAListOfNewDomainsRaisesOnce pins the finding: one for the client, with its evidence.
func TestAListOfNewDomainsRaisesOnce(t *testing.T) {
	from := moment(11, 20)
	found := watch(newDestination(), inOrder(person("c1", 0, 12), list("c1", from, 10, 5*time.Minute)))
	if subjects(found) != "c1 " {
		t.Fatalf("raised %q, want one finding without a domain", subjects(found))
	}
	c := found["c1 "]
	if c.Severity != "low" || c.Confidence != "low" || c.WindowSeconds != 7200 || c.ClientTag != "staff" ||
		!c.FirstSeen.Equal(from) || !c.LastSeen.Equal(from.Add(45*time.Minute)) {
		t.Errorf("candidate %+v", c)
	}
	want := []Evidence{
		{Metric: "new_domain_periods", Value: 10, Threshold: 8, Comparator: ">="},
		{Metric: "times_usual", Value: 10, Threshold: 3, Comparator: ">="},
	}
	for i := range want {
		if i >= len(c.Evidence) || c.Evidence[i].Metric != want[i].Metric || c.Evidence[i].Value != want[i].Value || c.Evidence[i].Threshold != want[i].Threshold {
			t.Fatalf("evidence %+v, want %+v", c.Evidence, want)
		}
	}
	quoted := c.Evidence[0].Examples
	if len(quoted) != 3 || quoted[0] != fmt.Sprintf("c1-%d-9.example", from.Add(45*time.Minute).Unix()) {
		t.Errorf("examples %v, want the last three domains, newest first", quoted)
	}
}

func TestListsThatRaise(t *testing.T) {
	for name, recs := range map[string][]Record{
		"after one other busy day":              inOrder(person("c1", 0, 12), list("c1", moment(8, 13), 10, 5*time.Minute), list("c1", moment(11, 13), 10, 5*time.Minute)),
		"across midnight":                       inOrder(person("c1", 0, 13), list("c1", moment(11, 23), 10, 5*time.Minute)),
		"after a busy day in the learning time": inOrder(person("c1", 0, 12), list("c1", moment(4, 13), 10, 5*time.Minute), list("c1", moment(11, 13), 10, 5*time.Minute)),
		"across midnight, after a busy day":     inOrder(person("c1", 0, 13), list("c1", moment(4, 13), 10, 5*time.Minute), list("c1", moment(11, 23), 10, 5*time.Minute)),
		"with gaps":                             inOrder(person("c1", 0, 12), list("c1", moment(11, 13), 10, 12*time.Minute)),
	} {
		if got := subjects(watch(newDestination(), recs)); got != "c1 " {
			t.Errorf("%s: raised %q", name, got)
		}
	}
}

// TestAWeeklyListIsNamedOnce pins what one earlier day is worth: the second list of a weekly job
// raises, the third does not.
func TestAWeeklyListIsNamedOnce(t *testing.T) {
	d := newDestination()
	recs := inOrder(person("c1", 0, 16), list("c1", moment(1, 20), 10, 5*time.Minute), list("c1", moment(8, 20), 10, 5*time.Minute), list("c1", moment(15, 20), 10, 5*time.Minute))
	c, raised := watch(d, recs)["c1 "]
	if !raised || !c.LastSeen.Before(moment(9, 0)) {
		t.Errorf("raised %v, last at %s, want only the second list", raised, c.LastSeen)
	}
}

func TestListsThatDoNot(t *testing.T) {
	often := person("c1", 0, 12)
	for _, d := range []int{2, 4, 11} {
		often = inOrder(often, list("c1", moment(d, 13), 10, 5*time.Minute))
	}
	// The day's highest count stays when the evening brings in one more.
	evening := inOrder(often, list("c1", moment(2, 20), 1, time.Minute), list("c1", moment(4, 20), 1, time.Minute))
	var search []Record
	for i := range 10 {
		search = append(search, visit("c1", "www.usual.example.", moment(11, 20).Add(time.Duration(i)*5*time.Minute)))
	}
	known := person("c1", 0, 12)
	for _, r := range list("c1", moment(11, 13), 10, 5*time.Minute) {
		before := r
		before.ClientID, before.At = "c2", moment(2, 9)
		known = append(known, before, r)
	}
	for name, recs := range map[string][]Record{
		"one page with thirty parts":    inOrder(person("c1", 0, 12), list("c1", moment(11, 13), 30, time.Second)),
		"seven periods":                 inOrder(person("c1", 0, 12), list("c1", moment(11, 14), 7, 5*time.Minute)),
		"spread over the day":           inOrder(person("c1", 0, 12), list("c1", moment(11, 9), 14, 30*time.Minute)),
		"a client that does it often":   often,
		"often, and one in the evening": evening,
		"a search between two sites":    inOrder(person("c1", 0, 12), search, list("c1", moment(11, 20).Add(time.Second), 10, 5*time.Minute)),
		"domains others know":           inOrder(known),
		"during the learning time":      inOrder(person("c1", 0, 7), list("c1", moment(5, 13), 10, 5*time.Minute)),
		"a client that is new itself":   inOrder(person("c1", 0, 12), person("c2", 9, 12), list("c2", moment(11, 13), 10, 5*time.Minute)),
		"a client hardly ever here":     inOrder(person("c1", 0, 12), person("c2", 0, 2), list("c2", moment(11, 13), 10, 5*time.Minute)),
		"while the deployment relearns": inOrder(person("c1", 0, 9), person("c1", 14, 18), list("c1", moment(17, 13), 10, 5*time.Minute)),
	} {
		if got := subjects(watch(newDestination(), recs)); got != "" {
			t.Errorf("%s: raised %q", name, got)
		}
	}
}

// TestARestartInAListChangesNothing pins that the periods and the usual ones are restored.
func TestARestartInAListChangesNothing(t *testing.T) {
	recs := inOrder(person("c1", 0, 12), list("c1", moment(11, 20), 10, 5*time.Minute))
	d, stored := newDestination(), map[string][]byte{}
	watch(d, recs[:len(recs)-5])
	next := restarted(d, stored)
	next.Observe(recs[len(recs)-15:len(recs)-5], time.Time{}) // the replay
	c := watch(next, recs[len(recs)-5:])["c1 "]
	if len(c.Evidence) != 2 || c.Evidence[0].Value != 10 || !c.FirstSeen.Equal(moment(11, 20)) {
		t.Errorf("after a restart in the middle: %+v", c)
	}
}

// TestRowsOfTheFirstVersionAreRead pins the upgrade: nothing learned is lost, new domains are
// judged at once, and lists only after their own learning time.
func TestRowsOfTheFirstVersionAreRead(t *testing.T) {
	d := newDestination()
	watch(d, person("c1", 0, 11))
	var rows []storage.MemoryRow
	for _, row := range d.Unsaved() {
		row.Value[0] = 1
		if row.Key[:1] == clientKey {
			row.Value = row.Value[:1+clientSizeV1]
		}
		rows = append(rows, row)
	}
	upgraded := func() *Destination {
		next := newDestination()
		next.Remember(rows)
		return next
	}
	next := upgraded()
	if left := next.Unsaved(); len(left) != 0 || next.Learning() || next.clients.Len() != 1 {
		t.Fatalf("%d rows were not read, learning %v", len(left), next.Learning())
	}
	night := inOrder(person("c1", 11, 12), calls("c1", "fresh.example.", 11, 20, 21, 22, 23))
	if got := subjects(watch(next, night)); got != "c1 fresh.example" {
		t.Errorf("raised %q for a new domain on the day of the upgrade", got)
	}
	if got := subjects(watch(upgraded(), inOrder(person("c1", 11, 13), list("c1", moment(12, 13), 10, 5*time.Minute)))); got != "" {
		t.Errorf("raised %q before it counted for a week", got)
	}
	if got := subjects(watch(upgraded(), inOrder(person("c1", 11, 20), list("c1", moment(19, 13), 10, 5*time.Minute)))); got != "c1 " {
		t.Errorf("raised %q a week after the upgrade", got)
	}
	if size := binary.Size(clientPast{}); size <= clientSizeV1 {
		t.Errorf("a client row has %d bytes, no more than version 1", size)
	}
	if rows = slices.DeleteFunc(rows, func(r storage.MemoryRow) bool { return r.Key[:1] != clientKey }); len(rows) != 1 {
		t.Fatalf("%d client rows", len(rows))
	}
	whole := rows[0].Value
	for name, value := range map[string][]byte{"cut": whole[:20], "too long": append(slices.Clone(whole), 0)} {
		rows[0].Value = value
		if next := upgraded(); next.clients.Len() != 0 {
			t.Errorf("a row of version 1 that is %s was read", name)
		}
	}
}

// daemon asks for one usual domain every two hours, day and night.
func daemon(client string, from, to int) []Record {
	return calls(client, "www.usual.example.", from, everyOther(0, (to-from)*24)...)
}

func TestAListFromAMachineNeedsFewerPeriods(t *testing.T) {
	from := moment(11, 20).Add(5 * time.Minute)
	c, raised := watch(newDestination(), inOrder(daemon("c1", 0, 12), list("c1", moment(4, 13), 2, time.Minute), list("c1", from, 12, 110*time.Second)))["c1 "]
	if !raised || c.Severity != "low" || c.Confidence != "low" || !c.FirstSeen.Equal(from) {
		t.Fatalf("raised %v: %+v", raised, c)
	}
	want := []Evidence{
		{Metric: "new_domain_periods", Value: 5, Threshold: 4, Comparator: ">="},
		{Metric: "times_usual", Value: 5, Threshold: 3, Comparator: ">="},
		{Metric: "new_domains", Value: 12, Threshold: 12, Comparator: ">="},
		{Metric: "new_domains_before", Value: 2, Threshold: 2, Comparator: "<="},
	}
	if len(c.Evidence) != len(want) {
		t.Fatalf("evidence %+v", c.Evidence)
	}
	for i, e := range c.Evidence {
		if e.Examples = nil; e.Metric != want[i].Metric || e.Value != want[i].Value || e.Threshold != want[i].Threshold || e.Comparator != want[i].Comparator {
			t.Errorf("evidence %+v, want %+v", e, want[i])
		}
	}
}

// TestAMachineAcrossMidnight pins that the domains are counted from the day the span began, and
// that they do not count as the machine's past.
func TestAMachineAcrossMidnight(t *testing.T) {
	recs := inOrder(daemon("c1", 0, 13), list("c1", moment(11, 23).Add(15*time.Minute), 16, 110*time.Second))
	if got := subjects(watch(newDestination(), recs)); got != "c1 " {
		t.Errorf("raised %q", got)
	}
}

func TestShortListsThatDoNot(t *testing.T) {
	short := list("c1", moment(11, 20).Add(5*time.Minute), 14, 110*time.Second)
	for name, recs := range map[string][]Record{
		"a person":                      inOrder(person("c1", 0, 12), short),
		"a machine with a new past":     inOrder(daemon("c1", 0, 12), list("c1", moment(4, 13), 3, time.Minute), short),
		"twelve domains in ten hours":   inOrder(daemon("c1", 0, 12), list("c1", moment(11, 9).Add(5*time.Minute), 24, 25*time.Minute)),
		"eleven domains":                inOrder(daemon("c1", 0, 12), short[:11]),
		"many domains in three periods": inOrder(daemon("c1", 0, 12), list("c1", moment(11, 20).Add(5*time.Minute), 28, 30*time.Second)),
	} {
		if got := subjects(watch(newDestination(), recs)); got != "" {
			t.Errorf("%s: raised %q", name, got)
		}
	}
}

// TestARestartInAShortListChangesNothing pins that the replay counts the domains again, and each
// of them once.
func TestARestartInAShortListChangesNothing(t *testing.T) {
	short := list("c1", moment(11, 20).Add(5*time.Minute), 12, 110*time.Second)
	twice := func(recs []Record) (out []Record) {
		for _, r := range recs {
			out = append(out, r, r)
		}
		return out
	}
	for _, n := range []int{12, 11} {
		d, stored := newDestination(), map[string][]byte{}
		recs := inOrder(daemon("c1", 0, 12), twice(short[:8]))
		watch(d, recs)
		next := restarted(d, stored)
		next.Observe(recs[len(recs)-18:], time.Time{}) // the replay
		c, raised := watch(next, twice(short[8:n]))["c1 "]
		if raised != (n == 12) {
			t.Errorf("%d domains around a restart: raised %v", n, raised)
		}
		if raised && len(c.Evidence[0].Examples) != 3 {
			t.Errorf("examples %v", c.Evidence[0].Examples)
		}
	}
}

// TestOneBuildIsNeverAList pins the least number of periods, whatever the setting, and that the
// domains kept for it are bounded.
func TestOneBuildIsNeverAList(t *testing.T) {
	cfg := DefaultDestinationConfig()
	cfg.MinPeriods = 3
	d := NewDestination(StateFactory{MaxClients: 100, MaxDomains: 1000}, cfg)
	recs := inOrder(daemon("c1", 0, 12), list("c1", moment(11, 20).Add(5*time.Minute), 28, time.Second))
	if got := subjects(watch(d, recs)); got != "" {
		t.Errorf("raised %q", got)
	}
	if kept := d.recent.At(stableHash("c1")); kept == nil || len(kept.fresh) != burstDomains {
		t.Errorf("kept %+v, want %d domains", kept, burstDomains)
	}
}
