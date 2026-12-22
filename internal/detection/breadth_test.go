package detection

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func newBreadth() *Breadth {
	return NewBreadth(StateFactory{MaxClients: 8, MaxDomains: 8}, DefaultBreadthConfig())
}

// hostWalk returns n distinct readable host names that hold no numbers.
func hostWalk(n int) []string {
	first := []string{"mail", "portal", "backup", "staging", "wiki", "remote", "vault", "print", "search", "media"}
	second := []string{"", "old", "new", "test", "dev", "main", "lab", "shop", "office", "branch"}
	out := make([]string, n)
	for i := range out {
		out[i] = strings.TrimSuffix(first[i%10]+"-"+second[i/10%10], "-")
	}
	return out
}

// walk builds one client's allowed queries for host names under example.com, a minute apart.
func walk(client string, hosts []string, at time.Time) []Record {
	out := asks(client, hosts, at, time.Minute)
	for i := range out {
		out[i].Action = actionAllow
	}
	return out
}

func TestAWalkRaisesAndExplainsItself(t *testing.T) {
	d, batch := newBreadth(), walk("c1", hostWalk(20), entropyStart)
	if got := d.Observe(batch[:19], time.Time{}); len(got) != 0 {
		t.Fatalf("19 names raised %+v, the threshold is 20", got)
	}
	got := d.Observe(batch[19:], time.Time{})
	if len(got) != 1 {
		t.Fatalf("the twentieth name raised %d candidates, want 1", len(got))
	}
	c, e := got[0], evidenceOf(got[0])
	if c.ClientID != "c1" || c.ClientTag != "staff" || c.Domain != "example.com" || c.Severity != "low" || !c.FirstSeen.Equal(entropyStart) || !c.LastSeen.Equal(batch[19].At) {
		t.Fatalf("candidate %+v does not describe the walk", c)
	}
	hosts := e["distinct_hosts"]
	if hosts.Value != 20 || hosts.Threshold != 20 || strings.Join(hosts.Examples, " ") != strings.Join(hostWalk(20)[17:], " ") {
		t.Fatalf("evidence %+v, want 20 names and the newest three", hosts)
	}
	if e["times_broadest_other_client"].Value != 20 || e["mean_generated_text_bits"].Value > 0 || e["missing_hosts"].Value != 0 || len(e) != 4 {
		t.Fatalf("evidence %+v", c.Evidence)
	}
	if again := d.Observe(batch, time.Time{}); len(again) != 1 || evidenceOf(again[0])["distinct_hosts"].Value != 20 {
		t.Fatalf("a pass that ran again raised %+v, want the same 20 names", again)
	}
}

func TestMissingHostsRaiseTheSeverity(t *testing.T) {
	for missing, want := range map[int]string{9: "low", 10: "medium"} {
		batch := walk("c1", hostWalk(20), entropyStart)
		for i := range missing {
			batch[i].Rcode = rcodeNXDomain
		}
		got := newBreadth().Observe(batch, time.Time{})
		if len(got) != 1 || got[0].Severity != want || evidenceOf(got[0])["missing_hosts"].Value != float64(missing) {
			t.Errorf("%d of 20 missing: %+v, want severity %s", missing, got, want)
		}
	}
}

// TestOrdinaryHostNamesDoNotCount names, for each rule, the traffic it exists for. Each case
// would raise without its rule.
func TestOrdinaryHostNamesDoNotCount(t *testing.T) {
	numbered, titles, random := make([]string, 60), make([]string, 60), make([]string, 60)
	service, idn := make([]string, 60), make([]string, 60)
	rng := rand.New(rand.NewSource(1))
	for i, h := range hostWalk(60) {
		numbered[i] = fmt.Sprintf("tile%d", i)
		titles[i] = h + "-and-other-stories"
		random[i] = randomText(rng, "bcdfghjklmnpqrstvwxz", 8)
		service[i] = "_" + h
		idn[i] = "xn--" + h + "-kva"
	}
	refused, private := walk("c1", hostWalk(60), entropyStart), walk("c1", hostWalk(60), entropyStart)
	for i := range refused {
		refused[i].Action = "nxdomain"
		private[i].Name = strings.Replace(private[i].Name, "example.com", "office.internal", 1)
	}
	var returned []Record
	for i := range 3 {
		returned = append(returned, walk("c1", hostWalk(19), entropyStart.Add(time.Duration(i)*19*time.Minute))...)
	}
	returned = append(returned, walk("c1", hostWalk(38)[19:], entropyStart.Add(time.Hour))...)
	for name, batch := range map[string][]Record{
		"numbered hosts":        walk("c1", numbered, entropyStart),
		"titles":                walk("c1", titles, entropyStart),
		"generated labels":      walk("c1", random, entropyStart),
		"service discovery":     walk("c1", service, entropyStart),
		"internationalized":     walk("c1", idn, entropyStart),
		"refused by policy":     refused,
		"private suffix":        private,
		"an unbound source":     walk("", hostWalk(60), entropyStart),
		"hosts returned to":     returned,
		"names over two window": asks("c1", hostWalk(60), entropyStart, 13*time.Minute),
	} {
		if name == "names over two window" {
			for i := range batch {
				batch[i].Action = actionAllow
			}
		}
		if got := newBreadth().Observe(batch, time.Time{}); len(got) != 0 {
			t.Errorf("%s raised %+v", name, got)
		}
	}
}

// TestWalkingAListTwiceStillRaises pins that one return does not make a name a host in use.
// The list is exactly the threshold long, so losing one name would silence the second walk.
func TestWalkingAListTwiceStillRaises(t *testing.T) {
	d := newBreadth()
	d.Observe(walk("c1", hostWalk(20), entropyStart), time.Time{})
	if got := d.Observe(walk("c1", hostWalk(20), entropyStart.Add(time.Hour)), time.Time{}); len(got) != 1 {
		t.Fatalf("the second walk raised %d candidates, want 1", len(got))
	}
}

// TestTheDeploymentSetsTheNorm covers both comparisons with other clients.
func TestTheDeploymentSetsTheNorm(t *testing.T) {
	names := hostWalk(100)
	d := newBreadth()
	d.Observe(walk("c1", names[:19], entropyStart), time.Time{})
	d.Observe(walk("c2", names[:19], entropyStart), time.Time{})
	if got := d.Observe(walk("c1", names[19:38], entropyStart.Add(time.Hour)), time.Time{}); len(got) != 0 {
		t.Errorf("19 names of its own beside 19 shared ones raised %+v", got)
	}
	d = newBreadth()
	d.Observe(walk("c2", names[:19], entropyStart), time.Time{})
	if got := d.Observe(walk("c1", names[19:56], entropyStart), time.Time{}); len(got) != 0 {
		t.Errorf("37 names beside a client with 19 raised %+v, want twice as many first", got)
	}
	got := d.Observe(walk("c1", names[56:57], entropyStart.Add(time.Hour)), time.Time{})
	if len(got) != 1 || evidenceOf(got[0])["times_broadest_other_client"].Value != 2 {
		t.Errorf("38 names beside a client with 19 raised %+v, want one at twice the norm", got)
	}
}

func TestBreadthStateIsBounded(t *testing.T) {
	d, names := newBreadth(), make([]string, 300)
	rng := rand.New(rand.NewSource(1))
	for i := range names {
		names[i] = syllable(rng) + syllable(rng) + syllable(rng) + syllable(rng)
	}
	for i := range 50 {
		for c := range 6 {
			batch := walk(fmt.Sprintf("c%d", c), names[c*40:c*40+100], entropyStart)
			for j := range batch {
				batch[j].Name = strings.Replace(batch[j].Name, "example.com", fmt.Sprintf("example%d.com", i), 1)
			}
			d.Observe(batch, time.Time{})
		}
	}
	for _, s := range d.Structures() {
		if s.Len != 8 || s.Cap != 8 || s.Evictions == 0 {
			t.Errorf("%s: %+v, want 8 kept and evictions counted", s.Name, s)
		}
	}
	if d.drops == 0 {
		t.Error("overwritten names were not counted")
	}
	for _, e := range d.pairs.entries {
		if len(e.value.hosts) != 80 || len(e.value.examples) > exampleLabels {
			t.Fatalf("a pair holds %d names and %d examples", len(e.value.hosts), len(e.value.examples))
		}
	}
	for _, e := range d.parents.entries {
		if len(e.value.names.labels) != sharedHistory || len(e.value.broad) != broadClients {
			t.Fatalf("a parent holds %d names and %d clients", len(e.value.names.labels), len(e.value.broad))
		}
	}
}

func syllable(rng *rand.Rand) string {
	return string("bdfgklmnprst"[rng.Intn(12)]) + string("aeiou"[rng.Intn(5)])
}

func TestBreadthConfigValidate(t *testing.T) {
	if err := DefaultBreadthConfig().Validate(); err != nil {
		t.Fatalf("the defaults are refused: %v", err)
	}
	for name, change := range map[string]func(*BreadthConfig){
		"window":     func(c *BreadthConfig) { c.Window = 0 },
		"few labels": func(c *BreadthConfig) { c.MinLabels = 4 },
		"labels":     func(c *BreadthConfig) { c.MinLabels = 257 },
	} {
		cfg := DefaultBreadthConfig()
		change(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s: a value that does not apply was accepted", name)
		}
	}
}

// BenchmarkBreadthPerName is the cost of one recorded name: a host in use, and a new name with
// both histories full.
func BenchmarkBreadthPerName(b *testing.B) {
	rng := rand.New(rand.NewSource(1))
	names := make([]string, 4096)
	for i := range names {
		names[i] = syllable(rng) + syllable(rng) + syllable(rng) + syllable(rng)
	}
	for name, hosts := range map[string][]string{"known": hostWalk(10), "new": names} {
		b.Run(name, func(b *testing.B) {
			d, batch := newBreadth(), walk("c1", hosts, entropyStart)
			for i := range batch {
				batch[i].At = entropyStart
			}
			d.Observe(batch, time.Time{})
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				d.Observe(batch[i%len(batch):i%len(batch)+1], time.Time{})
			}
		})
	}
}
