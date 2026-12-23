package detection

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// destinationStart is a Monday, midnight.
var destinationStart = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)

func newDestination() *Destination {
	return NewDestination(StateFactory{MaxClients: 100, MaxDomains: 1000}, DefaultDestinationConfig())
}

// moment is an hour of a day of the test, and half past.
func moment(days, hour int) time.Time {
	return destinationStart.Add(time.Duration(days)*day + time.Duration(hour)*time.Hour + 30*time.Minute)
}

func visit(client, name string, at time.Time) Record {
	return Record{ClientID: client, ClientTag: "staff", Name: name, QType: 1, Action: actionAllow, At: at}
}

// person is a machine used from nine to five on the given days, with a new site every day.
func person(client string, from, to int) []Record {
	var out []Record
	for d := from; d < to; d++ {
		for h := 9; h < 17; h++ {
			out = append(out, visit(client, "www.usual.example.", moment(d, h)))
		}
		out = append(out, visit(client, fmt.Sprintf("www.day%d-%s.example.", d, client), moment(d, 12)))
	}
	return out
}

// shift is a machine used in the same hours every day, never for anything new.
func shift(client string, from, to int) []Record {
	var out []Record
	for d := range 12 {
		for h := from; h < to; h++ {
			out = append(out, visit(client, "www.usual.example.", moment(d, h)))
		}
	}
	return out
}

// machine asks for its two names every hour of the first days.
func machine(client string, days int) []Record {
	var out []Record
	for d := range days {
		for h := range 24 {
			out = append(out, visit(client, []string{"time.maker.example.", "api.maker.example."}[h%2], moment(d, h)))
		}
	}
	return out
}

// calls asks for one name in each of the hours of a day; hours from 24 on are the next day's.
func calls(client, name string, onDay int, hours ...int) []Record {
	var out []Record
	for _, h := range hours {
		out = append(out, visit(client, name, moment(onDay, h).Add(time.Minute)))
	}
	return out
}

func inOrder(lists ...[]Record) []Record {
	out := slices.Concat(lists...)
	slices.SortStableFunc(out, func(a, b Record) int { return a.At.Compare(b.At) })
	return out
}

// watch feeds records in passes of one and returns the last candidate for each client and domain.
func watch(d *Destination, recs []Record) map[string]Candidate {
	out := map[string]Candidate{}
	for i := range recs {
		for _, c := range d.Observe(recs[i:i+1], recs[i].At) {
			out[c.ClientID+" "+c.Domain] = c
		}
	}
	return out
}

func subjects(found map[string]Candidate) string {
	return strings.Join(slices.Sorted(maps.Keys(found)), ", ")
}

// TestCallsWhileNobodyIsThereRaise pins the finding and its evidence.
func TestCallsWhileNobodyIsThereRaise(t *testing.T) {
	recs := inOrder(person("c1", 0, 12), calls("c1", "sync.fresh.example.", 11, 20, 21, 22, 23, 24))
	found := watch(newDestination(), recs)
	if subjects(found) != "c1 fresh.example" {
		t.Fatalf("raised %q", subjects(found))
	}
	c := found["c1 fresh.example"]
	if c.Severity != "low" || c.Confidence != "low" || c.ClientTag != "staff" || c.WindowSeconds != 86400 {
		t.Errorf("candidate %+v", c)
	}
	if want := moment(11, 20).Add(time.Minute); !c.FirstSeen.Equal(want) || !c.LastSeen.Equal(want.Add(4*time.Hour)) {
		t.Errorf("seen %s to %s", c.FirstSeen, c.LastSeen)
	}
	got := map[string]float64{}
	for _, e := range c.Evidence {
		got[e.Metric] = e.Value
	}
	want := map[string]float64{"distinct_hours": 5, "usually_idle_hours": 5, "domain_age_hours": 4, "clients": 1}
	if !maps.Equal(got, want) {
		t.Errorf("evidence %v, want %v", got, want)
	}
}

// TestNewDestinationsThatRaise and the next test hold one property of the rule in each case.
func TestNewDestinationsThatRaise(t *testing.T) {
	night := []int{20, 21, 22, 23, 24, 25}
	for name, tc := range map[string]struct {
		recs []Record
		want string
	}{
		"a machine that runs by itself, at any hour": {
			inOrder(machine("s1", 12), calls("s1", "fresh.example.", 11, 9, 11, 13, 15)), "s1 fresh.example"},
		"two clients at once": {
			inOrder(person("c1", 0, 12), person("c2", 0, 12), calls("c1", "fresh.example.", 11, night...), calls("c2", "fresh.example.", 11, night...)),
			"c1 fresh.example, c2 fresh.example"},
		"a machine that set itself up from many domains": {
			inOrder(machine("s1", 12), calls("s1", "one.example.", 0, 3), calls("s1", "two.example.", 0, 3), calls("s1", "three.example.", 0, 3), calls("s1", "fresh.example.", 11, 9, 11, 13, 15)), "s1 fresh.example"},
		"several names of one domain": {
			inOrder(person("c1", 0, 12), calls("c1", "a.fresh.example.", 11, 20, 22), calls("c1", "b.fresh.example.", 11, 21, 23)), "c1 fresh.example"},
		"in the second night": {
			inOrder(person("c1", 0, 13), calls("c1", "fresh.example.", 11, night...), calls("c1", "fresh.example.", 12, night...)), "c1 fresh.example"},
		// Known limits: an ordinary change that looks the same.
		"a server that takes up a new service": {
			inOrder(machine("s1", 12), calls("s1", "api.supplier.example.", 11, night...)), "s1 supplier.example"},
	} {
		if got := subjects(watch(newDestination(), tc.recs)); got != tc.want {
			t.Errorf("%s: raised %q, want %q", name, got, tc.want)
		}
	}
}

func TestNewDestinationsThatDoNot(t *testing.T) {
	night := []int{20, 21, 22, 23, 24, 25}
	fresh := func(client string) []Record { return calls(client, "fresh.example.", 11, night...) }
	with := func(recs []Record, change func(*Record)) []Record {
		for i := range recs {
			change(&recs[i])
		}
		return recs
	}
	for name, recs := range map[string][]Record{
		"during the learning time":         inOrder(person("c1", 0, 7), calls("c1", "fresh.example.", 5, night...)),
		"a new site in working hours":      inOrder(person("c1", 0, 12), calls("c1", "fresh.example.", 11, 9, 10, 11, 12, 13, 14)),
		"three hours only":                 inOrder(person("c1", 0, 12), calls("c1", "fresh.example.", 11, 20, 21, 22)),
		"four hours on separate days":      inOrder(person("c1", 0, 14), calls("c1", "fresh.example.", 9, 20, 21), calls("c1", "fresh.example.", 11, 20, 21)),
		"known before to someone else":     inOrder(person("c1", 0, 12), calls("c2", "fresh.example.", 2, 9), fresh("c1")),
		"known before to the client":       inOrder(person("c1", 0, 12), calls("c1", "fresh.example.", 2, 9), fresh("c1")),
		"three clients took it up":         inOrder(person("c1", 0, 12), calls("c2", "fresh.example.", 11, 9), calls("c3", "fresh.example.", 11, 9), fresh("c1")),
		"working late":                     inOrder(person("c1", 0, 12), calls("c1", "www.usual.example.", 11, night...), fresh("c1")),
		"a client that is new itself":      inOrder(person("c1", 0, 12), person("c2", 8, 12), fresh("c2")),
		"a client hardly ever here":        inOrder(person("c1", 0, 12), person("c2", 0, 2), fresh("c2")),
		"a client that works at night":     inOrder(person("c1", 0, 12), machine("c1", 12), fresh("c1")),
		"a machine often changed":          inOrder(machine("s1", 12), calls("s1", "one.example.", 3, 1), calls("s1", "two.example.", 4, 1), calls("s1", "three.example.", 5, 1), fresh("s1")),
		"a quick upgrade of a server":      inOrder(machine("s1", 13), calls("s1", "fresh.example.", 11, 9, 9, 9, 10), calls("s1", "fresh.example.", 12, 14)),
		"a domain that does not exist":     inOrder(person("c1", 0, 12), with(fresh("c1"), func(r *Record) { r.Rcode = rcodeNXDomain })),
		"a domain refused by policy":       inOrder(person("c1", 0, 12), with(fresh("c1"), func(r *Record) { r.Action = "block" })),
		"a client without a binding":       inOrder(person("c1", 0, 12), fresh("")),
		"clients without a binding":        inOrder(person("", 0, 12), fresh("")),
		"a client first seen last week":    inOrder(person("c1", 0, 12), person("c2", 6, 12), fresh("c2")),
		"while learning again":             inOrder(person("c1", 0, 9), person("c1", 14, 18), calls("c1", "fresh.example.", 17, night...)),
		"a new site on a shared terminal":  inOrder(shift("c1", 9, 17), calls("c1", "fresh.example.", 11, 9, 10, 11, 12, 13)),
		"the same with a late shift":       inOrder(shift("c1", 3, 19), calls("c1", "fresh.example.", 11, 9, 10, 11, 12, 13)),
		"a name nobody could register":     inOrder(person("c1", 0, 12), calls("c1", "printer.local.", 11, night...)),
		"an agent every two hours":         inOrder(person("c1", 0, 12), calls("c1", "agent.old.example.", 0, everyOther(0, 11*24)...), calls("c1", "agent.fresh.example.", 11, everyOther(1, 24)...)),
		"a phone that is on all night":     inOrder(person("c1", 0, 12), calls("c1", "push.phone.example.", 0, everyOther(0, 12*24)...), fresh("c1")),
		"after a week it is no longer new": inOrder(person("c1", 0, 20), calls("c1", "fresh.example.", 9, 12), calls("c1", "fresh.example.", 17, night...)),
	} {
		if got := subjects(watch(newDestination(), recs)); got != "" {
			t.Errorf("%s: raised %q", name, got)
		}
	}
}

// everyOther returns every second hour from one up to another.
func everyOther(from, to int) (hours []int) {
	for h := from; h < to; h += 2 {
		hours = append(hours, h)
	}
	return hours
}

// TestLearningStartsAgainWhenTheBaselineIsLost pins the two ways to lose it: nothing heard for
// days, and a used domain pushed out of a full set. One-off names push out no used domain.
func TestLearningStartsAgainWhenTheBaselineIsLost(t *testing.T) {
	d := newDestination()
	if !d.Learning() {
		t.Error("a detector that saw nothing claims to know what is usual")
	}
	watch(d, person("c1", 0, 8))
	if d.Learning() {
		t.Error("still learning after a week")
	}
	watch(d, person("c1", 13, 14))
	if !d.Learning() {
		t.Error("five days without a lookup did not restart the learning")
	}

	flood := func(perDomain int) *Destination {
		d := NewDestination(StateFactory{MaxClients: 10, MaxDomains: 20}, DefaultDestinationConfig())
		watch(d, person("c1", 0, 9))
		for i := range 100 {
			for visits := range perDomain {
				watch(d, []Record{visit("c2", fmt.Sprintf("name%d.example.", i), moment(9+visits, 9))})
			}
		}
		return d
	}
	if d := flood(1); d.Learning() || !d.kept.Has(stableHash("usual.example")) {
		t.Error("names asked for once pushed out a used domain")
	}
	if d := flood(2); !d.Learning() {
		t.Error("used domains were pushed out and the detector still claims to know what is new")
	}
}

// TestOldEntriesAreForgotten pins that what nobody asks for leaves memory and the store.
func TestOldEntriesAreForgotten(t *testing.T) {
	d := newDestination()
	watch(d, inOrder(calls("c9", "once.example.", 0, 9), calls("c9", "twice.example.", 0, 9), calls("c9", "twice.example.", 1, 9), person("c1", 0, 36)))
	d.Saved()
	watch(d, person("c1", 36, 38))
	removed := 0
	for _, row := range d.Unsaved() {
		if row.Value == nil {
			removed++
		}
	}
	// Two domains and the client, and the first day's own site of c1.
	if d.clients.Len() != 1 || d.once.Has(stableHash("once.example")) || d.kept.Has(stableHash("twice.example")) || removed < 3 {
		t.Errorf("%d clients kept, %d rows removed", d.clients.Len(), removed)
	}
}

// restarted stores what a detector learned and builds another from it.
func restarted(d *Destination, stored map[string][]byte) *Destination {
	for _, row := range d.Unsaved() {
		if row.Value == nil {
			delete(stored, row.Key)
			continue
		}
		stored[row.Key] = row.Value
	}
	d.Saved()
	var rows []storage.MemoryRow
	for _, k := range slices.Sorted(maps.Keys(stored)) {
		rows = append(rows, storage.MemoryRow{Key: k, Value: stored[k]})
	}
	next := newDestination()
	next.Remember(rows)
	return next
}

// TestARestartChangesNothing pins that a detector restarted after every day, with the last day
// replayed as the runtime does, raises what one that never stopped raises and knows the same.
func TestARestartChangesNothing(t *testing.T) {
	recs := inOrder(person("c1", 0, 13), machine("s1", 13),
		calls("c1", "fresh.example.", 11, 20, 21, 22, 23, 24, 25), calls("s1", "other.example.", 10, 22, 23, 24, 25, 26))
	whole, stopped := newDestination(), newDestination()
	want, got := map[string]Candidate{}, map[string]Candidate{}
	stored := map[string][]byte{}
	for d := range 14 {
		from, to := destinationStart.Add(time.Duration(d)*day), destinationStart.Add(time.Duration(d+1)*day)
		today := slices.DeleteFunc(slices.Clone(recs), func(r Record) bool { return r.At.Before(from) || !r.At.Before(to) })
		before := slices.DeleteFunc(slices.Clone(recs), func(r Record) bool { return r.At.Before(from.Add(-day)) || !r.At.Before(from) })
		maps.Copy(want, watch(whole, today))
		stopped = restarted(stopped, stored)
		if len(before) > 0 {
			stopped.Observe(before, from)
		}
		maps.Copy(got, watch(stopped, today))
	}
	if subjects(want) != "c1 fresh.example, s1 other.example" || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("restarted: %v\nwithout:   %v", got, want)
	}
	if whole.clock != stopped.clock || whole.clients.Len() != stopped.clients.Len() || whole.kept.Len() != stopped.kept.Len() || whole.once.Len() != stopped.once.Len() {
		t.Error("the restarted detector knows something else")
	}
}

// TestTheLeastRecentlyActiveGoFirstAfterARestart pins that restoring keeps the order of eviction.
func TestTheLeastRecentlyActiveGoFirstAfterARestart(t *testing.T) {
	d := newDestination()
	for i := range 6 {
		watch(d, calls("c1", fmt.Sprintf("name%d.example.", i), i, 9))
	}
	d.Saved()
	for i := range 6 { // stored in the opposite order
		d.unsaved[domainKey+stableHash(fmt.Sprintf("name%d.example", i))] = true
	}
	rows := d.Unsaved()
	slices.SortFunc(rows, func(a, b storage.MemoryRow) int { return strings.Compare(b.Key, a.Key) })
	small := NewDestination(StateFactory{MaxClients: 10, MaxDomains: 3}, DefaultDestinationConfig())
	small.Remember(rows)
	for i := range 6 {
		if got := small.once.Has(stableHash(fmt.Sprintf("name%d.example", i))); got != (i >= 3) {
			t.Errorf("name %d kept: %v", i, got)
		}
	}
}

// TestAStoredRowThatCannotBeReadIsRemoved pins that damage costs one entry and does not stay.
func TestAStoredRowThatCannotBeReadIsRemoved(t *testing.T) {
	d := newDestination()
	for _, row := range []storage.MemoryRow{
		{Key: "c0102030405060708", Value: []byte{memoryVersion, 1, 2}},
		{Key: "d0102030405060708", Value: append([]byte{memoryVersion + 1}, make([]byte, 29)...)},
		{Key: "x01", Value: []byte{memoryVersion}},
	} {
		d.Remember([]storage.MemoryRow{row})
		got := d.Unsaved()
		if len(got) != 1 || got[0].Key != row.Key || got[0].Value != nil {
			t.Errorf("row %s: %+v is to be written", row.Key, got)
		}
		d.Saved()
	}
	d.Remember([]storage.MemoryRow{{Key: ""}, {Key: "dzz"}})
	if d.clients.Len()+d.once.Len()+d.kept.Len() != 0 {
		t.Error("a damaged row became an entry")
	}
}

// TestDetectorsSupportEachOther pins the confidence of two findings about one client and domain.
func TestDetectorsSupportEachOther(t *testing.T) {
	d := newDestination()
	own := watch(d, inOrder(person("c1", 0, 12), calls("c1", "sync.fresh.example.", 11, 20, 21, 22, 23)))["c1 fresh.example"]
	own.Detector = destinationName
	other := func(client, domain, confidence string) Candidate {
		return Candidate{Detector: "beacon.fixed_interval", ClientID: client, Domain: domain, Severity: "medium", Confidence: confidence}
	}
	raised := []Candidate{
		own,
		other("c1", "sync.fresh.example", "medium"), // the same client and domain
		other("c1", "www.usual.example", "low"),     // nothing new
		other("c2", "sync.fresh.example", "low"),    // a client that never asked for it
		other("c1", "", "low"),                      // about the client as a whole
		other("c1", "usual.example", "low"),         // the domain itself, and nothing new
	}
	d.Enrich(raised)
	for i, want := range []string{"medium", "high", "low", "low", "low", "low"} {
		if raised[i].Confidence != want {
			t.Errorf("candidate %d has confidence %s, want %s", i, raised[i].Confidence, want)
		}
	}
	if raised[0].Severity != "low" || raised[1].Severity != "medium" {
		t.Error("a severity changed")
	}
	if last := raised[0].Evidence[len(raised[0].Evidence)-1]; last.Metric != "agreeing_detectors" || last.Value != 1 {
		t.Errorf("evidence %+v", last)
	}
	if last := raised[1].Evidence[len(raised[1].Evidence)-1]; last.Metric != "domain_age_hours" {
		t.Errorf("evidence %+v", last)
	}

	alone := []Candidate{own}
	d.Enrich(alone)
	if alone[0].Confidence != "low" {
		t.Error("a finding nobody supports gained confidence")
	}
}

func TestDestinationConfigIsValidated(t *testing.T) {
	if err := DefaultDestinationConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []DestinationConfig{
		{Learning: 3 * day, MinHours: 4, MinPeriods: 8}, {Learning: 15 * day, MinHours: 4, MinPeriods: 8},
		{Learning: 7 * day, MinHours: 1, MinPeriods: 8}, {Learning: 7 * day, MinHours: 25, MinPeriods: 8},
		{Learning: 7 * day, MinHours: 4, MinPeriods: 2}, {Learning: 7 * day, MinHours: 4, MinPeriods: 25},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
}

// BenchmarkDestinationPerRecord measures a lookup of a used domain and one of a new domain.
func BenchmarkDestinationPerRecord(b *testing.B) {
	for name, build := range map[string]func(i int) string{
		"used": func(int) string { return "www.usual.example." },
		"new":  func(i int) string { return fmt.Sprintf("www.n%d.example.", i%5000) },
	} {
		b.Run(name, func(b *testing.B) {
			d := NewDestination(StateFactory{MaxClients: 4096, MaxDomains: 16384}, DefaultDestinationConfig())
			watch(d, person("c1", 0, 9))
			recs := make([]Record, 5000)
			for i := range recs {
				recs[i] = visit("c1", build(i), moment(9, 9))
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				d.Observe(recs[i%5000:i%5000+1], time.Time{})
			}
		})
	}
}
