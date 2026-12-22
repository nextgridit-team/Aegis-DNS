package detection

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"
)

func newDGA() *DGA {
	return NewDGA(StateFactory{MaxClients: 8, MaxDomains: 512}, DefaultDGAConfig())
}

// unlikelyNames returns n distinct registered names that read as generated text.
func unlikelyNames(n int) []string {
	rng := rand.New(rand.NewSource(1))
	out := make([]string, 0, n)
	for len(out) < n {
		if s := randomText(rng, base32Alphabet, 14); scoreSubdomain(s).bits >= 3 {
			out = append(out, s+".test")
		}
	}
	return out
}

// wordNames returns n distinct registered names made of words.
func wordNames(n int) []string {
	words := []string{"garden", "winter", "silver", "market", "window", "travel", "planet", "bridge", "simple", "river"}
	var out []string
	for _, a := range words {
		for _, b := range words {
			for _, c := range words {
				out = append(out, a+b+c+".example")
			}
		}
	}
	return out[:n]
}

// lookups builds one client's allowed queries, one a second.
func lookups(client string, names []string, rcode int, at time.Time) []Record {
	out := make([]Record, len(names))
	for i, n := range names {
		out[i] = Record{At: at.Add(time.Duration(i) * time.Second), ClientID: client, ClientTag: "staff", Name: n, QType: 1, Rcode: rcode, Action: "allow"}
	}
	return out
}

func evidenceOf(c Candidate) map[string]Evidence {
	out := map[string]Evidence{}
	for _, e := range c.Evidence {
		out[e.Metric] = e
	}
	return out
}

func TestUnlikelyFailedNamesRaiseAtTheThreshold(t *testing.T) {
	d, names := newDGA(), unlikelyNames(12)
	if got := d.Observe(lookups("c1", names[:11], 3, entropyStart), time.Time{}); len(got) != 0 {
		t.Fatalf("11 names raised %+v, the threshold is 12", got)
	}
	last := entropyStart.Add(time.Minute)
	got := d.Observe(lookups("c1", names[11:], 3, last), time.Time{})
	if len(got) != 1 {
		t.Fatalf("the twelfth name raised %d candidates, want 1", len(got))
	}
	c := got[0]
	if c.ClientID != "c1" || c.ClientTag != "staff" || c.Domain != "" || c.Severity != "medium" || !c.FirstSeen.Equal(entropyStart) || !c.LastSeen.Equal(last) {
		t.Fatalf("candidate %+v does not describe the client's run", c)
	}
	e := evidenceOf(c)
	if e["unlikely_failed_names"].Value != 12 || e["mean_generated_text_bits"].Value < 3 || len(e) != 2 {
		t.Fatalf("evidence %+v; want the two measures that crossed and no other", c.Evidence)
	}
	if ex := e["unlikely_failed_names"].Examples; len(ex) != 3 || ex[0] != names[11] {
		t.Fatalf("examples %v, want three names, newest first", ex)
	}
}

func TestAFailingRunOfWordsRaisesLow(t *testing.T) {
	got := newDGA().Observe(lookups("c1", wordNames(40), 3, entropyStart), time.Time{})
	if len(got) != 1 || got[0].Severity != "low" {
		t.Fatalf("40 failed word names raised %+v, want one low candidate", got)
	}
	e := evidenceOf(got[0])
	if e["failed_names"].Value != 40 || e["failed_percent"].Value != 100 || len(e) != 2 {
		t.Fatalf("evidence %+v", got[0].Evidence)
	}
}

func TestBothShapesTogetherRaiseHigh(t *testing.T) {
	got := newDGA().Observe(lookups("c1", unlikelyNames(200), 3, entropyStart), time.Time{})
	if len(got) != 1 || got[0].Severity != "high" || len(got[0].Evidence) != 4 {
		t.Fatalf("a run of 200 generated names raised %+v, want one high candidate with all evidence", got)
	}
}

// TestOrdinaryFailuresDoNotRaise names, for each rule, the traffic it exists for. Every case
// would raise without its rule.
func TestOrdinaryFailuresDoNotRaise(t *testing.T) {
	names := unlikelyNames(40)
	rename := func(format string) []string {
		out := make([]string, len(names))
		for i, n := range names {
			out[i] = fmt.Sprintf(format, n[:14])
		}
		return out
	}
	refused := lookups("c1", names, 3, entropyStart)
	for i := range refused {
		refused[i].Action = "nxdomain"
	}
	spread := lookups("c1", names, 3, entropyStart)
	for i := range spread {
		spread[i].At = entropyStart.Add(time.Duration(i) * 15 * time.Minute)
	}
	reverse := make([]string, 60)
	for i := range reverse {
		reverse[i] = fmt.Sprintf("1.2.0.%d.in-addr.arpa", i+1)
	}
	for name, batch := range map[string][]Record{
		"names local policy refused":     refused,
		"names that another client gets": append(lookups("c2", names, 0, entropyStart), lookups("c1", names, 3, entropyStart.Add(time.Minute))...),
		"one dead domain":                lookups("c1", rename("%s.example.com"), 3, entropyStart),
		"private suffixes":               lookups("c1", rename("%s.internal"), 3, entropyStart),
		"reverse lookups":                lookups("c1", reverse, 3, entropyStart),
		"single labels":                  lookups("c1", rename("%s"), 3, entropyStart),
		"names spread past the window":   spread,
		"names that resolve":             lookups("c1", names, 0, entropyStart),
		"upstream failures":              lookups("c1", names, 2, entropyStart),
		"an unbound source":              lookups("", names, 3, entropyStart),
		"mostly working word names":      append(lookups("c1", wordNames(100)[50:], 0, entropyStart), lookups("c1", wordNames(50), 3, entropyStart.Add(time.Minute))...),
	} {
		if got := newDGA().Observe(batch, time.Time{}); len(got) != 0 {
			t.Errorf("%s raised %+v", name, got)
		}
	}
}

func TestADGAPassThatRunsAgainRaisesAgain(t *testing.T) {
	d, batch := newDGA(), lookups("c1", unlikelyNames(20), 3, entropyStart)
	first, second := d.Observe(batch, time.Time{}), d.Observe(batch, time.Time{})
	if len(first) != 1 || len(second) != 1 || evidenceOf(second[0])["unlikely_failed_names"].Value != 20 {
		t.Fatalf("first %+v, second %+v; want the same 20 names both times", first, second)
	}
}

func TestDGAStateIsBounded(t *testing.T) {
	d, names := newDGA(), unlikelyNames(300)
	for c := range 20 {
		client := fmt.Sprintf("c%d", c)
		d.Observe(lookups(client, names, 3, entropyStart), time.Time{})
		var working []string
		for i := range 300 {
			working = append(working, fmt.Sprintf("site%dx%d.example", c, i))
		}
		d.Observe(lookups(client, working, 0, entropyStart), time.Time{})
	}
	s := d.Structures()
	if s[0].Len != 8 || s[0].Evictions != 12 || s[0].Drops != 20*(300-160) {
		t.Errorf("clients: %+v, want 8 kept, 12 evicted, %d names overwritten", s[0], 20*140)
	}
	if s[1].Len != 512 || s[1].Evictions != 20*300-512 {
		t.Errorf("resolved domains: %+v, want the cap of 512", s[1])
	}
	for _, e := range d.clients.entries {
		if len(e.value.failed) != 160 || len(e.value.exists) != 160 {
			t.Fatalf("a client holds %d failed and %d existing names, want 160 each", len(e.value.failed), len(e.value.exists))
		}
	}
}

func TestDGAConfigValidate(t *testing.T) {
	if err := DefaultDGAConfig().Validate(); err != nil {
		t.Fatalf("the defaults are refused: %v", err)
	}
	for name, change := range map[string]func(*DGAConfig){
		"window":            func(c *DGAConfig) { c.Window = 0 },
		"names":             func(c *DGAConfig) { c.MinNames = 1 },
		"unreachable names": func(c *DGAConfig) { c.MinNames = 161 },
		"bits":              func(c *DGAConfig) { c.MinBits = 0 },
		"failed":            func(c *DGAConfig) { c.MinFailed = 1 },
		"failed cap":        func(c *DGAConfig) { c.MinFailed = 257 },
		"percent":           func(c *DGAConfig) { c.MinFailedPercent = 101 },
	} {
		cfg := DefaultDGAConfig()
		change(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s: a value that does not apply was accepted", name)
		}
	}
}

// BenchmarkDGAPerName is the cost of one recorded name against a full client history.
func BenchmarkDGAPerName(b *testing.B) {
	names := unlikelyNames(1024)
	for name, batch := range map[string][]Record{
		"resolves": lookups("c1", names, 0, entropyStart),
		"fails":    lookups("c1", names, 3, entropyStart),
	} {
		b.Run(name, func(b *testing.B) {
			d := newDGA()
			d.Observe(slices.Concat(lookups("c1", names[:160], 0, entropyStart), batch), time.Time{})
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				d.Observe(batch[i%1024:i%1024+1], time.Time{})
			}
		})
	}
}
