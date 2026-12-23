package corpus

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestTheHistorySplitIsReproducibleAndSeparate pins that one seed gives one history and that
// its clients belong to no other split.
func TestTheHistorySplitIsReproducibleAndSeparate(t *testing.T) {
	a, b := Generate(7), Generate(7)
	if !reflect.DeepEqual(a.History, b.History) {
		t.Fatal("two corpora from one seed have different histories")
	}
	seen := map[string]bool{}
	for _, split := range []Split{Tuning, HeldOut, Challenge, History} {
		for _, cl := range a.Split(split) {
			if seen[cl.ID] {
				t.Fatalf("client %s appears twice in the corpus", cl.ID)
			}
			seen[cl.ID] = true
		}
	}
}

// historyClients groups the history clients by behaviour.
func historyClients(c *Corpus) map[string][]Client {
	out := map[string][]Client{}
	for _, cl := range c.History {
		out[cl.Behaviour] = append(out[cl.Behaviour], cl)
	}
	return out
}

// TestEveryHistoryBehaviourIsLabelledAndInside pins the bookkeeping: each behaviour is there
// with its label, and every record is in order and inside the seventeen days.
func TestEveryHistoryBehaviourIsLabelledAndInside(t *testing.T) {
	clients := historyClients(Generate(7))
	for _, b := range historyBehaviours {
		want := 1
		if b.shared {
			want = sharedInstances
		}
		if len(clients[b.name]) != want {
			t.Errorf("%s has %d clients, want %d", b.name, len(clients[b.name]), want)
		}
		for _, cl := range clients[b.name] {
			if cl.Attack != b.attack {
				t.Errorf("%s is labelled attack=%v", b.name, cl.Attack)
			}
			last := historyStart
			for _, r := range cl.Records {
				if r.At.Before(last) || !r.At.Before(historyStart.Add(historySpan)) {
					t.Fatalf("%s has a record at %s after one at %s", b.name, r.At, last)
				}
				last = r.At
			}
		}
	}
}

// TestTheHistoryHasWorkingDaysNightsAndWeekends pins the rhythm a detector learns from.
func TestTheHistoryHasWorkingDaysNightsAndWeekends(t *testing.T) {
	office := historyClients(Generate(7))["history-office"][0]
	perDay, domains := map[string]int{}, map[string]int{}
	for _, r := range office.Records {
		if h := r.At.Hour(); h < 8 || h > 17 {
			t.Fatalf("a lookup at %s, outside working hours", r.At)
		}
		perDay[r.At.Format(time.DateOnly)]++
		domains[registered(r.Name)]++
	}
	for d := historyStart; d.Before(historyStart.Add(historySpan)); d = d.Add(day) {
		n := perDay[d.Format(time.DateOnly)]
		weekend := d.Weekday() == time.Saturday || d.Weekday() == time.Sunday
		if weekend && n > 3 || !weekend && n < 14 {
			t.Errorf("%s has %d lookups", d.Format("Mon 2006-01-02"), n)
		}
	}
	repeated := 0
	for _, n := range domains {
		if n > 1 {
			repeated += n
		}
	}
	if 2*repeated < len(office.Records) {
		t.Errorf("only %d of %d lookups are for a domain asked for more than once", repeated, len(office.Records))
	}
}

// registered returns a name's last two labels.
func registered(name string) string {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	return strings.Join(labels[max(len(labels)-2, 0):], ".")
}

// TestWhatIsNewBeginsAfterTheLearningPeriod pins, for each behaviour built on something new, how
// many domains this client asks for repeatedly and first asked for after the learning period,
// and how many other clients ask for them.
func TestWhatIsNewBeginsAfterTheLearningPeriod(t *testing.T) {
	c := Generate(7)
	learned := historyStart.Add(historyLearning)
	first := map[string]map[string]time.Time{} // domain, client
	count := map[string]map[string]int{}
	for _, r := range c.Records(History) {
		d := registered(r.Name)
		if first[d] == nil {
			first[d], count[d] = map[string]time.Time{}, map[string]int{}
		}
		if _, ok := first[d][r.ClientID]; !ok {
			first[d][r.ClientID] = r.At
		}
		count[d][r.ClientID]++
	}
	// fresh counts one client's new, repeated domains that exactly users clients ask for.
	fresh := func(behaviour string, users int) int {
		n := 0
		id := historyClients(c)[behaviour][0].ID
		for d, clients := range first {
			if at, ok := clients[id]; ok && !at.Before(learned) && count[d][id] > 1 && len(clients) == users {
				n++
			}
		}
		return n
	}
	for behaviour, want := range map[string]int{
		"history-new-beacon": 1, "history-new-burst": 40, "history-new-few": 3, "history-new-at-night": 1,
		"history-server-new": 1, "history-vendor-moved": 1, "history-office": 0, "history-night-rate": 0,
		"history-monday-rush": 0, "history-rare-job": 0, "history-new-by-day": 1, "history-appliance-new": 1,
		"history-late-night": 2, "history-server-upgrade": 1, "history-time-zone": 1,
		"history-till-new": 1, "history-tablet-holiday": 1,
	} {
		if got := fresh(behaviour, 1); got != want {
			t.Errorf("%s has %d new domains of its own, want %d", behaviour, got, want)
		}
	}
	if got := fresh("history-team-tool", sharedInstances); got < 1 {
		t.Error("the team's tool is not new to all of the team")
	}
}

// TestTheNewcomerAndTheReturnedDevice pins the two clients whose history has a hole in it.
func TestTheNewcomerAndTheReturnedDevice(t *testing.T) {
	clients := historyClients(Generate(7))
	if at := clients["history-newcomer"][0].Records[0].At; at.Before(historyStart.Add(historyLearning)) {
		t.Errorf("the newcomer was already there at %s", at)
	}
	recs, gap := clients["history-returning"][0].Records, time.Duration(0)
	for i := 1; i < len(recs); i++ {
		gap = max(gap, recs[i].At.Sub(recs[i-1].At))
	}
	if gap < 14*day {
		t.Errorf("the returned device was away for %s, want two weeks", gap)
	}
}
