package detection

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

func newTunnel() *Tunnel {
	return NewTunnel(StateFactory{MaxClients: 8, MaxDomains: 512}, DefaultTunnelConfig())
}

// tunnelAsks builds one client's answered queries, one per subdomain, a second
// apart.
func tunnelAsks(client, parent string, subs []string, qtype uint16, at time.Time) []Record {
	out := make([]Record, len(subs))
	for i, s := range subs {
		out[i] = Record{At: at.Add(time.Duration(i) * time.Second), ClientID: client, ClientTag: "staff",
			Name: s + "." + parent, QType: qtype, Rcode: 0, Action: "allow"}
	}
	return out
}

// tunnelPayloads returns n distinct subdomains of the given length that read as
// payload: long labels of uniformly random text, scored above the shipped bits
// gate.
func tunnelPayloads(seed int64, n, length int) []string {
	rng := rand.New(rand.NewSource(seed)) // #nosec G404 -- a fixed synthetic stream
	seen := make(map[string]struct{}, n)
	out := make([]string, 0, n)
	for len(out) < n {
		s := randomText(rng, base32Alphabet, length)
		if scoreSubdomain(s).bits < 10 {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func TestTunnelRaisesAtItsThresholdAndExplainsItself(t *testing.T) {
	d, subs := newTunnel(), tunnelPayloads(3, 21, 32)
	if got := d.Observe(tunnelAsks("c1", "metrics.example", subs[:19], 1, entropyStart), time.Time{}); len(got) != 0 {
		t.Fatalf("19 subdomains raised %+v, the threshold is 20", got)
	}
	last := entropyStart.Add(time.Minute)
	got := d.Observe(tunnelAsks("c1", "metrics.example", subs[19:], 1, last), time.Time{})
	if len(got) != 1 {
		t.Fatalf("the twentieth subdomain raised %d candidates, want 1", len(got))
	}
	c := got[0]
	if c.ClientID != "c1" || c.ClientTag != "staff" || c.Domain != "metrics.example" || c.Severity != "medium" || c.Confidence != "medium" || c.WindowSeconds != 10800 {
		t.Fatalf("candidate %+v does not describe the client's traffic", c)
	}
	if !c.FirstSeen.Equal(entropyStart) || !c.LastSeen.Equal(last.Add(time.Second)) {
		t.Fatalf("candidate spans %v to %v, want the first ask to the last", c.FirstSeen, c.LastSeen)
	}
	e := evidenceOf(c)
	if e["distinct_labels"].Value != 21 || e["mean_subdomain_length"].Value != 32 || e["mean_generated_text_bits"].Value < 10 || len(e) != 6 {
		t.Fatalf("evidence %+v, want the six measures with 21 labels of 32 characters", c.Evidence)
	}
	if e["txt_share"].Value != 0 || e["query_volume"].Value != 21 || e["mean_name_length"].Value != 48 {
		t.Fatalf("evidence %+v, want address lookups recorded as the volume", c.Evidence)
	}
	if ex := e["distinct_labels"].Examples; len(ex) != 3 || ex[0] != subs[20] || ex[1] != subs[19] || ex[2] != subs[18] {
		t.Fatalf("examples %v, want three subdomains, newest first", ex)
	}
}

func TestABurstTXTTunnelRaisesHigh(t *testing.T) {
	got := newTunnel().Observe(tunnelAsks("c1", "metrics.example", tunnelPayloads(5, 60, 34), recordTXT, entropyStart), time.Time{})
	if len(got) != 1 || got[0].Severity != "high" || got[0].Confidence != "high" {
		t.Fatalf("60 TXT lookups raised %+v, want one high-confidence candidate", got)
	}
	e := evidenceOf(got[0])
	if e["query_volume"].Value != 60 || e["txt_share"].Value != 1 || e["mean_name_length"].Value != 50 {
		t.Fatalf("evidence %+v, want the volume, record-type mix and name length that make high", got[0].Evidence)
	}
}

func TestTunnelRaisesOncePerPairAndPass(t *testing.T) {
	a, b := tunnelPayloads(7, 25, 32), tunnelPayloads(8, 25, 32)
	batch := append(tunnelAsks("c1", "a.example", a, 1, entropyStart), tunnelAsks("c1", "b.example", b, 1, entropyStart)...)
	got := newTunnel().Observe(batch, time.Time{})
	if len(got) != 2 || got[0].Domain == got[1].Domain {
		t.Fatalf("two domains under one client raised %+v, want one candidate per domain", got)
	}
	if got[0].ClientID != "c1" || got[1].ClientID != "c1" {
		t.Fatalf("candidates %+v do not carry the client", got)
	}
}

func TestATunnelPassThatRunsAgainRaisesAgain(t *testing.T) {
	d, batch := newTunnel(), tunnelAsks("c1", "metrics.example", tunnelPayloads(9, 25, 32), 1, entropyStart)
	first, second := d.Observe(batch, time.Time{}), d.Observe(batch, time.Time{})
	if len(first) != 1 || len(second) != 1 || evidenceOf(second[0])["distinct_labels"].Value != 25 {
		t.Fatalf("first %+v, second %+v; want the same 25 subdomains both times", first, second)
	}
}

// TestHostNamesStopCounting names, for each rule, the traffic it exists for.
// Both cases would keep raising without their rule.
func TestNamesThatAreSharedOrReturnedToStopCounting(t *testing.T) {
	subs := tunnelPayloads(11, 25, 32)
	d := newTunnel()
	if got := d.Observe(tunnelAsks("c2", "metrics.example", subs, 1, entropyStart), time.Time{}); len(got) != 1 {
		t.Fatalf("the first client's tunnel raised %+v, want its own finding", got)
	}
	if again := d.Observe(tunnelAsks("c1", "metrics.example", subs, 1, entropyStart.Add(time.Minute)), time.Time{}); len(again) != 0 {
		t.Fatalf("names a second client asks for raised %+v, want them to count for neither", again)
	}

	d = newTunnel()
	batch := tunnelAsks("c1", "metrics.example", subs, 1, entropyStart)
	if got := d.Observe(batch, time.Time{}); len(got) != 1 {
		t.Fatalf("the client's own tunnel raised %+v, want its finding", got)
	}
	decaying := d.Observe(tunnelAsks("c1", "metrics.example", subs, 1, entropyStart.Add(2*time.Minute)), time.Time{})
	if len(decaying) != 1 || evidenceOf(decaying[0])["distinct_labels"].Value != 20 {
		t.Fatalf("returned-to names decayed to %+v, want the count falling through the threshold", decaying)
	}
	if gone := d.Observe(tunnelAsks("c1", "metrics.example", subs, 1, entropyStart.Add(4*time.Minute)), time.Time{}); len(gone) != 0 {
		t.Fatalf("names the client returned to raised %+v, want them to stop counting", gone)
	}
}

// TestTunnelIgnoresWhatItCannotJudge names, for each rule, the traffic it
// exists for. Every case would raise without its rule.
func TestTunnelIgnoresWhatItCannotJudge(t *testing.T) {
	subs, short := tunnelPayloads(13, 25, 32), tunnelPayloads(14, 25, 12)
	acme := make([]string, len(subs))
	for i, s := range subs {
		acme[i] = "_acme-challenge." + s
	}
	refused := tunnelAsks("c1", "metrics.example", subs, 1, entropyStart)
	for i := range refused {
		refused[i].Action = "nxdomain"
	}
	unanswered := tunnelAsks("c1", "metrics.example", subs, 1, entropyStart)
	for i := range unanswered {
		unanswered[i].Rcode = 3
	}
	spread := make([]Record, 25)
	for i, s := range subs {
		spread[i] = Record{At: entropyStart.Add(time.Duration(i) * 15 * time.Minute), ClientID: "c1", ClientTag: "staff",
			Name: s + ".metrics.example", QType: 1, Rcode: 0, Action: "allow"}
	}
	for name, batch := range map[string][]Record{
		"names local policy refused":     refused,
		"names that do not resolve":      unanswered,
		"labels too short for a payload": tunnelAsks("c1", "metrics.example", short, 1, entropyStart),
		"names made of words":            tunnelAsks("c1", "metrics.example", wordNames(25), 1, entropyStart),
		"acme challenges":                tunnelAsks("c1", "metrics.example", acme, 1, entropyStart),
		"an unbound source":              tunnelAsks("", "metrics.example", subs, 1, entropyStart),
		"names spread past the window":   spread,
	} {
		if got := newTunnel().Observe(batch, time.Time{}); len(got) != 0 {
			t.Errorf("%s raised %+v", name, got)
		}
	}
}

func TestSharedInfrastructureStopsRaising(t *testing.T) {
	subs := make([][]string, 9)
	for c := range subs {
		subs[c] = tunnelPayloads(int64(100+c), 25, 32)
	}
	var shared, apart []Record
	for i := range 25 { // interleaved: every client crosses before any one of them fills
		for c := range subs {
			shared = append(shared, tunnelAsks(fmt.Sprintf("c%d", c), "metrics.example", subs[c][i:i+1], 1, entropyStart)...)
			apart = append(apart, tunnelAsks(fmt.Sprintf("c%d", c), fmt.Sprintf("m%dx.example", c), subs[c][i:i+1], 1, entropyStart)...)
		}
	}
	if got := newTunnel().Observe(shared, time.Time{}); len(got) != 0 {
		t.Fatalf("nine clients under one domain raised %+v, want the domain to read as infrastructure", got)
	}
	if got := newTunnel().Observe(apart, time.Time{}); len(got) != 9 {
		t.Fatalf("the same nine clients apart raised %d candidates, want 9", len(got))
	}
}

// TestSharedInfrastructureQuietLapsesWhenAskersLeave pins the other half of the
// shared-infrastructure rule: the quiet is windowed, not latched, so a domain
// poisoned by a burst of askers raises again once the window has moved past
// them.
func TestSharedInfrastructureQuietLapsesWhenAskersLeave(t *testing.T) {
	subs := make([][]string, 9)
	for c := range subs {
		subs[c] = tunnelPayloads(int64(100+c), 25, 32)
	}
	var shared []Record
	for i := range 25 { // interleaved: every client crosses before any one of them fills
		for c := range subs {
			shared = append(shared, tunnelAsks(fmt.Sprintf("c%d", c), "metrics.example", subs[c][i:i+1], 1, entropyStart)...)
		}
	}
	d := newTunnel()
	if got := d.Observe(shared, time.Time{}); len(got) != 0 {
		t.Fatalf("nine clients under one domain raised %+v, want the domain to read as infrastructure", got)
	}
	// the eight others stop asking; a window later their crossings no longer count
	later := tunnelAsks("c0", "metrics.example", tunnelPayloads(300, 25, 32), 1, entropyStart.Add(4*time.Hour))
	if got := d.Observe(later, time.Time{}); len(got) != 1 {
		t.Fatalf("a lone client after the sharers left raised %d candidates, want its finding back", len(got))
	}
}

func TestTunnelStateIsBounded(t *testing.T) {
	d := newTunnel()
	for c := range 20 {
		client := fmt.Sprintf("c%d", c)
		d.Observe(tunnelAsks(client, fmt.Sprintf("d%dx.example", c), tunnelPayloads(1000+int64(c), 300, 32), 1, entropyStart), time.Time{})
	}
	for _, e := range d.pairs.entries {
		if len(e.value.subs) != 80 || len(e.value.queries) != 160 {
			t.Fatalf("a pair holds %d subdomains and %d queries, want the caps of 80 and 160",
				len(e.value.subs), len(e.value.queries))
		}
	}
	for _, e := range d.shared.entries {
		if len(e.value.askers) != 128 {
			t.Fatalf("a domain remembers %d askers, want the cap of 128", len(e.value.askers))
		}
	}
	s := d.Structures()
	if s[0].Len != 20 || s[0].Evictions != 0 || s[0].Drops != 20*(300-80) {
		t.Errorf("pairs: %+v, want 20 kept, none evicted, %d subdomains overwritten", s[0], 20*220)
	}
	for c := range 600 {
		client := fmt.Sprintf("e%d", c)
		d.Observe(tunnelAsks(client, fmt.Sprintf("e%dx.example", c), tunnelPayloads(2000+int64(c), 40, 32), 1, entropyStart), time.Time{})
	}
	s = d.Structures()
	if s[0].Len != 512 || s[0].Evictions != 620-512 {
		t.Errorf("pairs: %+v, want the cap of 512 with %d evicted", s[0], 620-512)
	}
	if s[1].Len != 512 || s[1].Evictions != 620-512 {
		t.Errorf("domains: %+v, want the cap of 512 with %d evicted", s[1], 620-512)
	}
}

func TestTunnelConfigValidate(t *testing.T) {
	if err := DefaultTunnelConfig().Validate(); err != nil {
		t.Fatalf("the defaults are refused: %v", err)
	}
	for name, change := range map[string]func(*TunnelConfig){
		"window":      func(c *TunnelConfig) { c.Window = 0 },
		"labels":      func(c *TunnelConfig) { c.MinLabels = 1 },
		"labels cap":  func(c *TunnelConfig) { c.MinLabels = 257 },
		"length":      func(c *TunnelConfig) { c.MinSubdomainLength = 3 },
		"length cap":  func(c *TunnelConfig) { c.MinSubdomainLength = 251 },
		"bits":        func(c *TunnelConfig) { c.MinBits = 0 },
		"volume":      func(c *TunnelConfig) { c.MinVolume = 1 },
		"volume cap":  func(c *TunnelConfig) { c.MinVolume = 1025 },
		"percent":     func(c *TunnelConfig) { c.MinTXTPercent = 0 },
		"percent cap": func(c *TunnelConfig) { c.MinTXTPercent = 101 },
		"name length": func(c *TunnelConfig) { c.MinNameLength = 3 },
		"name cap":    func(c *TunnelConfig) { c.MinNameLength = 251 },
	} {
		cfg := DefaultTunnelConfig()
		change(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s: a value that does not apply was accepted", name)
		}
	}
}

// BenchmarkTunnelPerName is the cost of one recorded name against a full
// client history.
func BenchmarkTunnelPerName(b *testing.B) {
	subs := tunnelPayloads(42, 1024, 32)
	for name, qtype := range map[string]uint16{"addresses": 1, "txt": recordTXT} {
		b.Run(name, func(b *testing.B) {
			d := newTunnel()
			d.Observe(tunnelAsks("c1", "metrics.example", subs[:80], qtype, entropyStart), time.Time{})
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				d.Observe(tunnelAsks("c1", "metrics.example", subs[i%1024:i%1024+1], qtype, entropyStart), time.Time{})
			}
		})
	}
}
