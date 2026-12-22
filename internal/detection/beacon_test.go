package detection

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func newBeacon() *Beacon {
	return NewBeacon(StateFactory{MaxClients: 8, MaxDomains: 64}, DefaultBeaconConfig())
}

// schedule builds n contacts of one client with one name, the gaps drawn by next.
func schedule(client, name string, start time.Time, n int, next func(i int) time.Duration) []Record {
	out := make([]Record, n)
	at := start
	for i := range out {
		out[i] = Record{At: at, ClientID: client, ClientTag: "staff", Name: name, QType: 1, Action: "allow"}
		at = at.Add(next(i))
	}
	return out
}

func every(d time.Duration) func(int) time.Duration { return func(int) time.Duration { return d } }

// warmed returns a detector that has already been watching for longer than beaconSettle, so a
// first sighting is new.
func warmed() *Beacon {
	d := newBeacon()
	d.Observe(schedule("other", "www.example.com", entropyStart.Add(-2*beaconSettle), 1, every(0)), time.Time{})
	return d
}

func TestABeaconRaisesAndExplainsItself(t *testing.T) {
	d := warmed()
	beats := schedule("c1", "c2.example.org", entropyStart, 21, every(200*time.Second))
	if got := d.Observe(beats[:20], time.Time{}); len(got) != 0 {
		t.Fatalf("19 intervals raised %+v, the threshold is 20", got)
	}
	got := d.Observe(beats[20:], time.Time{})
	if len(got) != 1 {
		t.Fatalf("the twentieth interval raised %d candidates, want 1", len(got))
	}
	c := got[0]
	if c.ClientID != "c1" || c.Domain != "c2.example.org" || c.Severity != "medium" || !c.FirstSeen.Equal(entropyStart) || !c.LastSeen.Equal(beats[20].At) {
		t.Fatalf("candidate %+v does not describe the beacon", c)
	}
	e := evidenceOf(c)
	if e["interval_seconds"].Value != 200 || e["interval_jitter"].Value != 0 || e["interval_samples"].Value != 20 || e["duration_seconds"].Value != 4000 || e["regular_percent"].Value != 100 || len(e) != 5 {
		t.Fatalf("evidence %+v", c.Evidence)
	}
}

func TestBeaconSeverity(t *testing.T) {
	severity := func(d *Beacon, interval time.Duration) Candidate {
		got := d.Observe(schedule("c1", "c2.example.org", entropyStart, 80, every(interval)), time.Time{})
		if len(got) != 1 {
			t.Fatalf("a beacon every %s raised %d candidates, want 1", interval, len(got))
		}
		return got[0]
	}
	if c := severity(newBeacon(), 200*time.Second); c.Severity != "low" {
		t.Errorf("a name present since the detector started reads %s, want low", c.Severity)
	}
	c := severity(warmed(), 302*time.Second)
	if e := evidenceOf(c)["interval_near_usual_record_lifetime"]; c.Severity != "low" || c.Confidence != "low" || e.Threshold != 300 {
		t.Errorf("an interval a record lifetime explains reads %s/%s with %+v, want low/low and 300 s", c.Severity, c.Confidence, e)
	}
}

// TestIrregularBeaconsStillRaise covers what malware does to its schedule and what the network
// does to it. The slowest case is the longest interval the shipped window can judge.
func TestIrregularBeaconsStillRaise(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for name, next := range map[string]func(int) time.Duration{
		"a quarter early or late": func(int) time.Duration { return 180*time.Second + time.Duration(rng.Int63n(int64(120*time.Second))) },
		"cut by up to half":       func(int) time.Duration { return 120*time.Second + time.Duration(rng.Int63n(int64(120*time.Second))) },
		// Three gaps in five are one beat and two are two, so without the allowance for
		// missed beats the regular share never reaches the threshold.
		"beats often missed": func(i int) time.Duration { return time.Duration(1+(i%5)%2) * 200 * time.Second },
		"every 70 minutes":   every(70 * time.Minute),
	} {
		if got := warmed().Observe(schedule("c1", "c2.example.org", entropyStart, 60, next), time.Time{}); len(got) != 1 {
			t.Errorf("%s: raised %d candidates, want 1", name, len(got))
		}
	}
}

// TestTwoClientsShareABeacon covers a second infected machine: a new name raises for both, a
// name that was always there is a product.
func TestTwoClientsShareABeacon(t *testing.T) {
	both := func(clients ...string) []Record {
		var out []Record
		for i := range 40 {
			for j, c := range clients {
				at := entropyStart.Add(time.Duration(i)*200*time.Second + time.Duration(j)*7*time.Second)
				out = append(out, schedule(c, "c2.example.org", at, 1, every(0))...)
			}
		}
		return out
	}
	if got := warmed().Observe(both("c1", "c2"), time.Time{}); len(got) != 2 {
		t.Errorf("a new name on two clients raised %d, want 2", len(got))
	}
	if got := newBeacon().Observe(both("c1", "c2"), time.Time{}); len(got) != 0 {
		t.Errorf("an established name on two clients raised %d, want 0", len(got))
	}
	if got := warmed().Observe(both("c1", "c2", "c3"), time.Time{}); len(got) != 0 {
		t.Errorf("a name on three clients raised %d, want 0", len(got))
	}
}

// TestOrdinaryRegularTrafficDoesNotRaise names, for each rule, the traffic it exists for.
func TestOrdinaryRegularTrafficDoesNotRaise(t *testing.T) {
	regular := func(client, name string) []Record {
		return schedule(client, name, entropyStart, 60, every(200*time.Second))
	}
	refused := regular("c1", "ads.example.org")
	for i := range refused {
		refused[i].Action = "nxdomain"
	}
	rng := rand.New(rand.NewSource(2))
	for name, batch := range map[string][]Record{
		"a refused name":     refused,
		"an unbound source":  regular("", "c2.example.org"),
		"an internal server": regular("c1", "printer.internal"),
		"reverse lookups":    regular("c1", "1.2.0.192.in-addr.arpa"),
		"a short retry loop": schedule("c1", "api.example.org", entropyStart, 60, every(10*time.Second)),
		"a person": schedule("c1", "news.example.org", entropyStart, 200, func(int) time.Duration {
			return beaconBurst + time.Duration(rng.ExpFloat64()*float64(3*time.Minute))
		}),
		"one burst of lookups": schedule("c1", "api.example.org", entropyStart, 2000, every(2*time.Second)),
	} {
		if got := warmed().Observe(batch, time.Time{}); len(got) != 0 {
			t.Errorf("%s raised %+v", name, got)
		}
	}
	d, raised := warmed(), 0
	for i := range 60 {
		at := entropyStart.Add(time.Duration(i) * 200 * time.Second)
		raised += len(d.Observe(append(schedule("c1", "imap.example.org", at, 1, every(0)), schedule("c1", "calendar.example.org", at, 1, every(0))...), time.Time{}))
	}
	if raised != 0 {
		t.Errorf("two regular names of one site raised %d times", raised)
	}
}

// TestSleepStartsTheHistoryAgain pins that contacts before a long gap do not count after it.
func TestSleepStartsTheHistoryAgain(t *testing.T) {
	d := warmed()
	d.Observe(schedule("c1", "c2.example.org", entropyStart, 19, every(200*time.Second)), time.Time{})
	if got := d.Observe(schedule("c1", "c2.example.org", entropyStart.Add(8*time.Hour), 15, every(200*time.Second)), time.Time{}); len(got) != 0 {
		t.Fatalf("15 contacts after a night asleep raised %+v", got)
	}
}

func TestABeaconPassThatRunsAgainRaisesAgain(t *testing.T) {
	d, batch := warmed(), schedule("c1", "c2.example.org", entropyStart, 30, every(200*time.Second))
	first, second := d.Observe(batch, time.Time{}), d.Observe(batch, time.Time{})
	if len(first) != 1 || len(second) != 1 || evidenceOf(second[0])["interval_samples"].Value != 29 {
		t.Fatalf("first %+v, second %+v; want the same 29 intervals both times", first, second)
	}
}

func TestBeaconStateIsBounded(t *testing.T) {
	d := newBeacon()
	for n := range 100 {
		for c := range 6 {
			d.Observe(schedule(fmt.Sprintf("c%d", c), fmt.Sprintf("h%d.example%d.com", n%7, n), entropyStart, 100, every(time.Minute)), time.Time{})
		}
	}
	for _, s := range d.Structures()[:3] { // the fourth has its own test
		if s.Len != 64 || s.Cap != 64 || s.Evictions == 0 {
			t.Errorf("%s: %+v, want 64 kept and evictions counted", s.Name, s)
		}
	}
	for _, e := range d.contacts.entries {
		if len(e.value.times) != 41 {
			t.Fatalf("a pair holds %d contacts, want 41", len(e.value.times))
		}
	}
	for _, e := range d.names.entries {
		if len(e.value.clients) != ordinarySharers {
			t.Fatalf("a name holds %d clients, want %d", len(e.value.clients), ordinarySharers)
		}
	}
	site := siteUse{}
	for h := range uint64(50) {
		site.markRegular(h, 0, time.Hour)
	}
	if len(site.regular) != regularNames {
		t.Fatalf("a site holds %d names, want %d", len(site.regular), regularNames)
	}
}

func TestBeaconConfigValidate(t *testing.T) {
	if err := DefaultBeaconConfig().Validate(); err != nil {
		t.Fatalf("the defaults are refused: %v", err)
	}
	for name, change := range map[string]func(*BeaconConfig){
		"window":           func(c *BeaconConfig) { c.Window = 0 },
		"few samples":      func(c *BeaconConfig) { c.MinSamples = 9 },
		"samples cap":      func(c *BeaconConfig) { c.MinSamples = 129 },
		"no duration":      func(c *BeaconConfig) { c.MinDuration = 0 },
		"duration too big": func(c *BeaconConfig) { c.MinDuration = 25 * time.Hour },
		"percent":          func(c *BeaconConfig) { c.MinRegularPercent = 49 },
		"percent cap":      func(c *BeaconConfig) { c.MinRegularPercent = 101 },
	} {
		cfg := DefaultBeaconConfig()
		change(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s: a value that does not apply was accepted", name)
		}
	}
	largest := DefaultBeaconConfig()
	largest.MinSamples = maxBeaconSamples
	d := NewBeacon(StateFactory{MaxDomains: 4}, largest)
	if got := d.Observe(schedule("c1", "c2.example.org", entropyStart, 400, every(200*time.Second)), time.Time{}); len(got) != 1 {
		t.Errorf("the largest history raised %d candidates, want 1", len(got))
	}
}

// BenchmarkBeaconPerName is the cost of one recorded name: first seen, and with a full history.
func BenchmarkBeaconPerName(b *testing.B) {
	fresh := make([]Record, 4096)
	for i := range fresh {
		fresh[i] = schedule("c1", fmt.Sprintf("h%d.example.com", i), entropyStart, 1, every(0))[0]
	}
	b.Run("fresh", func(b *testing.B) {
		d := newBeacon()
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			d.Observe(fresh[i%4096:i%4096+1], time.Time{})
		}
	})
	b.Run("regular", func(b *testing.B) {
		d := newBeacon()
		one := schedule("c1", "c2.example.org", entropyStart, 1, every(0))
		b.ReportAllocs()
		for b.Loop() {
			one[0].At = one[0].At.Add(200 * time.Second)
			d.Observe(one, time.Time{})
		}
	})
}
