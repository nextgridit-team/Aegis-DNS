package detection

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"
)

var entropyStart = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

func newEntropy() *SubdomainEntropy {
	return NewSubdomainEntropy(StateFactory{MaxClients: 8, MaxDomains: 8}, DefaultSubdomainEntropyConfig())
}

// payloads returns n distinct long random subdomains that all count.
func payloads(seed int64, n int) []string {
	rng := rand.New(rand.NewSource(seed))
	out := make([]string, 0, n)
	for len(out) < n {
		if s := randomText(rng, base32Alphabet, 40); scoreSubdomain(s).bits >= 6 {
			out = append(out, s)
		}
	}
	return out
}

// asks builds one client's queries for the subdomains under example.com, one every step.
func asks(client string, subs []string, at time.Time, step time.Duration) []Record {
	out := make([]Record, len(subs))
	for i, s := range subs {
		out[i] = Record{At: at.Add(time.Duration(i) * step), ClientID: client, ClientTag: "staff", Name: s + ".example.com", QType: 1}
	}
	return out
}

func TestSubdomainEntropyRaisesAtItsThresholdAndExplainsItself(t *testing.T) {
	d := newEntropy()
	subs := payloads(1, 16)
	if got := d.Observe(asks("c1", subs[:15], entropyStart, time.Minute), time.Time{}); len(got) != 0 {
		t.Fatalf("15 labels raised %+v, the threshold is 16", got)
	}
	last := entropyStart.Add(15 * time.Minute)
	got := d.Observe(asks("c1", subs[15:], last, 0), time.Time{})
	if len(got) != 1 {
		t.Fatalf("the sixteenth label raised %d candidates, want 1", len(got))
	}
	c := got[0]
	if c.ClientID != "c1" || c.ClientTag != "staff" || c.Domain != "example.com" || c.WindowSeconds != 7200 {
		t.Fatalf("candidate names the wrong subject: %+v", c)
	}
	if !c.FirstSeen.Equal(entropyStart) || !c.LastSeen.Equal(last) {
		t.Fatalf("seen %s to %s, want %s to %s", c.FirstSeen, c.LastSeen, entropyStart, last)
	}
	want := map[string]float64{"distinct_labels": 16, "label_characters": 640, "mean_generated_text_bits": 6, "mean_entropy_ratio": 0.8}
	for _, e := range c.Evidence {
		low, known := want[e.Metric]
		if !known || e.Value < low || e.Value < e.Threshold || e.Comparator != ">=" {
			t.Fatalf("evidence %+v does not show a crossed threshold", e)
		}
		delete(want, e.Metric)
	}
	if len(want) != 0 {
		t.Fatalf("evidence is missing %v", want)
	}
	if ex := c.Evidence[0].Examples; len(ex) != exampleLabels || ex[2] != subs[15] {
		t.Fatalf("examples %v, want the three newest labels", ex)
	}
}

func TestSubdomainEntropyRaisesOncePerPairAndPass(t *testing.T) {
	d := newEntropy()
	got := d.Observe(asks("c1", payloads(1, 200), entropyStart, time.Second), time.Time{})
	if len(got) != 1 {
		t.Fatalf("one tunnel in one pass raised %d candidates, want 1", len(got))
	}
	if got[0].Severity != "medium" || got[0].Confidence != "high" {
		t.Fatalf("a full history reads %s/%s, want medium/high", got[0].Severity, got[0].Confidence)
	}
	if s := d.Structures()[0]; s.Drops != 200-64 {
		t.Fatalf("drops=%d, want the %d labels a 64-label history overwrote", s.Drops, 200-64)
	}
}

// TestARepeatedPassRaisesAgain covers a pass that failed after detection: the runtime feeds the
// same rows again, and the finding must not be lost because the labels are already known.
func TestARepeatedPassRaisesAgain(t *testing.T) {
	d := newEntropy()
	batch := asks("c1", payloads(1, 20), entropyStart, time.Second)
	first, second := d.Observe(batch, time.Time{}), d.Observe(batch, time.Time{})
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("the pass raised %d, its repeat %d; want 1 and 1", len(first), len(second))
	}
	if a, b := first[0].Evidence[0].Value, second[0].Evidence[0].Value; a != 20 || b != 20 {
		t.Fatalf("measured %v then %v labels, want 20 both times", a, b)
	}
}

// TestHostNamesStopCounting covers the two signs that a hashed label is a host rather than a
// payload. Each case would raise without its rule.
func TestHostNamesStopCounting(t *testing.T) {
	subs := payloads(1, 24)
	t.Run("the client returns to them", func(t *testing.T) {
		d := newEntropy()
		var batch []Record
		for i, s := range subs {
			at := entropyStart.Add(time.Duration(2*i) * time.Minute)
			batch = append(batch, asks("c1", []string{s, s}, at, 90*time.Second)...)
		}
		if got := d.Observe(batch, time.Time{}); len(got) != 0 {
			t.Fatalf("re-resolved hosts raised %+v", got)
		}
	})
	t.Run("another client asks for them", func(t *testing.T) {
		d := newEntropy()
		var batch []Record
		for i, s := range subs {
			at := entropyStart.Add(time.Duration(i) * time.Minute)
			batch = append(batch, asks("c1", []string{s}, at, 0)...)
			batch = append(batch, asks("c2", []string{s}, at.Add(time.Second), 0)...)
		}
		if got := d.Observe(batch, time.Time{}); len(got) != 0 {
			t.Fatalf("shared hosts raised %+v", got)
		}
	})
	t.Run("a retry or address pair is not a return", func(t *testing.T) {
		d := newEntropy()
		var batch []Record
		for i, s := range subs {
			batch = append(batch, asks("c1", []string{s, s}, entropyStart.Add(time.Duration(i)*time.Minute), time.Second)...)
		}
		if got := d.Observe(batch, time.Time{}); len(got) != 1 {
			t.Fatalf("a payload asked twice within a second raised %d candidates, want 1", len(got))
		}
	})
}

func TestSubdomainEntropyIgnoresWhatItCannotJudge(t *testing.T) {
	subs := payloads(1, 40)
	for name, batch := range map[string][]Record{
		"labels spread beyond the window": asks("c1", subs, entropyStart, 10*time.Minute),
		"queries with no client binding":  asks("", subs, entropyStart, time.Second),
	} {
		if got := newEntropy().Observe(batch, time.Time{}); len(got) != 0 {
			t.Errorf("%s raised %+v", name, got)
		}
	}
	var registered []Record
	for i, s := range subs {
		registered = append(registered, Record{At: entropyStart.Add(time.Duration(i) * time.Second), ClientID: "c1", Name: s + ".com"})
	}
	d := newEntropy()
	if got := d.Observe(registered, time.Time{}); len(got) != 0 || d.pairs.Len() != 0 {
		t.Errorf("random registered names raised %d and kept %d entries; they have no subdomain", len(got), d.pairs.Len())
	}
}

// TestAPrefixCannotHideATunnel pins that the internationalized prefix is checked, not
// believed. Some random text does decode to one East Asian script and is let through, but
// far too little of it to keep a stream of labels under the threshold.
func TestAPrefixCannotHideATunnel(t *testing.T) {
	for seed := range int64(20) {
		subs := payloads(seed, 60)
		for i := range subs {
			subs[i] = idnPrefix + subs[i]
		}
		if got := newEntropy().Observe(asks("c1", subs, entropyStart, time.Second), time.Time{}); len(got) != 1 {
			t.Fatalf("seed %d: a tunnel behind the prefix raised %d candidates, want 1", seed, len(got))
		}
	}
}

// TestShortLabelsNeverAddUp pins the character threshold: a full history of five-character
// host identifiers does not carry enough to be a payload, though many of them count.
func TestShortLabelsNeverAddUp(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	subs := make([]string, 2000)
	for i := range subs {
		subs[i] = randomText(rng, "0123456789abcdef", 5)
	}
	if got := newEntropy().Observe(asks("c1", subs, entropyStart, time.Second), time.Time{}); len(got) != 0 {
		t.Fatalf("short host identifiers raised %+v", got)
	}
}

// TestLetterCaseIsNotNewLabels covers resolvers that randomize the case of a query.
func TestLetterCaseIsNotNewLabels(t *testing.T) {
	d := newEntropy()
	sub := payloads(1, 1)[0]
	var subs []string
	for i := range 30 {
		subs = append(subs, strings.ToUpper(sub[:i+1])+sub[i+1:])
	}
	if got := d.Observe(asks("c1", subs, entropyStart, time.Second), time.Time{}); len(got) != 0 {
		t.Fatalf("one label in 30 spellings raised %+v", got)
	}
}

// TestSubdomainEntropyStateIsBounded drives random labels at more domains than the cap.
func TestSubdomainEntropyStateIsBounded(t *testing.T) {
	d := newEntropy()
	subs := payloads(1, 300)
	for i := range 50 {
		for _, r := range asks("c1", subs, entropyStart, time.Second) {
			r.Name = strings.TrimSuffix(r.Name, "example.com") + fmt.Sprintf("example%d.com", i)
			d.Observe([]Record{r}, time.Time{})
		}
	}
	for _, s := range d.Structures() {
		if s.Len > 8 || s.Cap != 8 || s.Evictions != 50-8 {
			t.Errorf("%s: %+v, want 8 entries and 42 evictions", s.Name, s)
		}
	}
	for _, e := range d.pairs.entries {
		if len(e.value.labels) != 64 || len(e.value.examples) != exampleLabels {
			t.Fatalf("a pair holds %d labels and %d examples", len(e.value.labels), len(e.value.examples))
		}
	}
	for _, e := range d.shared.entries {
		if len(e.value.labels) != sharedHistory {
			t.Fatalf("a domain holds %d labels", len(e.value.labels))
		}
	}
}

func TestSubdomainEntropyConfigValidate(t *testing.T) {
	if err := DefaultSubdomainEntropyConfig().Validate(); err != nil {
		t.Fatalf("the defaults are refused: %v", err)
	}
	for name, change := range map[string]func(*SubdomainEntropyConfig){
		"window":     func(c *SubdomainEntropyConfig) { c.Window = 0 },
		"few labels": func(c *SubdomainEntropyConfig) { c.MinLabels = 1 },
		"labels":     func(c *SubdomainEntropyConfig) { c.MinLabels = 257 },
		"characters": func(c *SubdomainEntropyConfig) { c.MinCharacters = 0 },
		"bits":       func(c *SubdomainEntropyConfig) { c.MinBits = 0 },
	} {
		cfg := DefaultSubdomainEntropyConfig()
		change(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s: a value that does not apply was accepted", name)
		}
	}
}

// TestStatusDoesNotReadALiveDetector runs the status read against a working pass; the race
// detector fails it if status reaches into state the pass is writing.
func TestStatusDoesNotReadALiveDetector(t *testing.T) {
	r := &Runtime{Detectors: []Detector{newEntropy()}, Config: DefaultConfig()}
	r.prepare()
	if got := r.Status().Detectors[0].Structures; len(got) != 2 {
		t.Fatalf("status before the first pass shows %d structures, want 2", len(got))
	}
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		for ctx.Err() == nil {
			_ = r.Status()
		}
	})
	for i := range int64(50) {
		r.feedDetectors(asks("c1", payloads(i, 20), entropyStart, time.Second), entropyStart)
	}
	stop()
	wg.Wait()
	if got := r.Status().Detectors[0].Structures[0].Len; got != 1 {
		t.Fatalf("status shows %d pairs after the passes, want 1", got)
	}
}

// BenchmarkSubdomainEntropyPerName is the cost of one recorded name, by the path it takes.
func BenchmarkSubdomainEntropyPerName(b *testing.B) {
	idn := make([]string, 256)
	words := make([]string, 256)
	for i := range idn {
		idn[i], words[i] = "xn--80aesfpebagmfblc0a", fmt.Sprintf("summer-garden-%d", i)
	}
	long := payloads(1, 1024)
	for i := range long {
		long[i] = strings.Join([]string{long[i], long[(i+1)%1024], long[(i+2)%1024], long[(i+3)%1024], long[(i+4)%1024]}, ".")
	}
	for name, subs := range map[string][]string{"readable": words, "idn": idn, "payload": payloads(1, 1024), "longest": long} {
		b.Run(name, func(b *testing.B) {
			d := newEntropy()
			batch := asks("c1", subs, entropyStart, time.Second)
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				d.Observe(batch[i%len(batch):i%len(batch)+1], entropyStart)
			}
		})
	}
}
