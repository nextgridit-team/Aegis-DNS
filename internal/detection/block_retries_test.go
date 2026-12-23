package detection

import (
	"slices"
	"testing"
	"time"
)

// blocked is one record a policy answered itself: an NXDOMAIN under a named rule.
func blocked(client, name, rule string, at time.Time) Record {
	return Record{ClientID: client, ClientTag: "staff", Name: name, QType: 1, Rcode: rcodeNXDomain, Action: "nxdomain", RuleID: rule, At: at}
}

func newBlockRetries() *BlockRetries {
	return NewBlockRetries(StateFactory{MaxClients: 100, MaxDomains: 1000}, DefaultBlockRetriesConfig())
}

// timer is how often a helper repeats: n asks, apart time between them.
type timer struct {
	n     int
	apart time.Duration
}

// retrying asks for one blocked name on a fixed timer.
func retrying(client, name, rule string, from time.Time, t timer) []Record {
	var out []Record
	for i := range t.n {
		out = append(out, blocked(client, name, rule, from.Add(time.Duration(i)*t.apart)))
	}
	return out
}

// bursts models a stub resolver: A and AAAA, with retransmissions, all inside one
// minute, once per quiet interval.
func bursts(client, name, rule string, from time.Time, t timer) []Record {
	var out []Record
	for i := range t.n {
		at := from.Add(time.Duration(i) * t.apart)
		for _, off := range []time.Duration{0, 2 * time.Second, 11 * time.Second, 33 * time.Second} {
			out = append(out, Record{ClientID: client, ClientTag: "staff", Name: name, QType: 1, Rcode: rcodeNXDomain, Action: "nxdomain", RuleID: rule, At: at.Add(off)})
		}
		out = append(out, Record{ClientID: client, ClientTag: "staff", Name: name, QType: 28, Rcode: rcodeNXDomain, Action: "nxdomain", RuleID: rule, At: at.Add(40 * time.Second)})
	}
	return out
}

// blockWatch feeds records one per pass and returns every candidate raised, in order.
func blockWatch(d *BlockRetries, recs []Record) []Candidate {
	var out []Candidate
	for i := range recs {
		out = append(out, d.Observe(recs[i:i+1], recs[i].At)...)
	}
	return out
}

// TestPersistenceRaises pins the finding: one per client and domain, with the count,
// the span, and the blocking rule as evidence.
func TestPersistenceRaises(t *testing.T) {
	from := moment(0, 9)
	found := blockWatch(newBlockRetries(), retrying("c1", "sync.c2channel.example.", "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103", from, timer{8, 5 * time.Minute}))
	// Once the thresholds are crossed, every later pass raises the pair again with
	// its newer numbers; the store's merge keeps them one finding.
	if len(found) != 2 {
		t.Fatalf("raised %d candidates, want one per pass once crossed", len(found))
	}
	for _, c := range found {
		if c.ClientID != "c1" || c.Domain != "c2channel.example" {
			t.Fatalf("candidate %+v is about another pair", c)
		}
	}
	c := found[len(found)-1]
	if c.ClientID != "c1" || c.Domain != "c2channel.example" {
		t.Fatalf("candidate %+v", c)
	}
	if c.Severity != "low" || c.Confidence != "low" || c.WindowSeconds != 86400 || c.ClientTag != "staff" ||
		!c.FirstSeen.Equal(from) || !c.LastSeen.Equal(from.Add(35*time.Minute)) {
		t.Errorf("candidate %+v", c)
	}
	want := []Evidence{
		{Metric: "blocked_attempts", Value: 8, Threshold: 6, Comparator: ">="},
		{Metric: "attempt_span_minutes", Value: 35, Threshold: 30, Comparator: ">="},
		{Metric: "blocking_rules", Value: 1, Threshold: 1, Comparator: ">=", Examples: []string{"b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103"}},
	}
	if len(c.Evidence) != len(want) {
		t.Fatalf("evidence %+v, want %+v", c.Evidence, want)
	}
	for i := range want {
		got, want := c.Evidence[i], want[i]
		if got.Metric != want.Metric || got.Value != want.Value || got.Threshold != want.Threshold ||
			got.Comparator != want.Comparator || !slices.Equal(got.Examples, want.Examples) {
			t.Fatalf("evidence %+v, want %+v", c.Evidence, want)
		}
	}
}

// TestStubRetriesDoNotCount pins the counting rule: a stub's burst is one attempt, so
// bursts with quiet gaps between them stay under the threshold and raise nothing.
func TestStubRetriesDoNotCount(t *testing.T) {
	from := moment(0, 9)
	found := blockWatch(newBlockRetries(), bursts("c1", "ads.marketing.example.", "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103", from, timer{5, 40 * time.Minute}))
	if len(found) != 0 {
		t.Fatalf("raised %d candidates from stub bursts, want 0", len(found))
	}
}

// TestAShortBurstDoesNotRaise pins the span floor: separate minutes that all fall
// inside half an hour do not raise.
func TestAShortBurstDoesNotRaise(t *testing.T) {
	found := blockWatch(newBlockRetries(), retrying("c1", "sync.c2channel.example.", "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103", moment(0, 9), timer{8, time.Minute}))
	if len(found) != 0 {
		t.Fatalf("raised %d candidates from a short burst, want 0", len(found))
	}
}

// TestAllowedLookupsNeverCount pins the filter: a name the policy forwards, however
// often it is asked for, is not a blocked attempt.
func TestAllowedLookupsNeverCount(t *testing.T) {
	recs := retrying("c1", "sync.c2channel.example.", "", moment(0, 9), timer{12, 5 * time.Minute})
	for i := range recs {
		recs[i].Action, recs[i].Rcode = actionAllow, rcodeSuccess
	}
	if found := blockWatch(newBlockRetries(), recs); len(found) != 0 {
		t.Fatalf("raised %d candidates from allowed lookups, want 0", len(found))
	}
}

// TestCNAMEBlocksAreAttributedToTheAskedName pins the attribution rule: the domain is
// the registered domain of the name the client asked for, never the target a CNAME
// rule would have sent it to.
func TestCNAMEBlocksAreAttributedToTheAskedName(t *testing.T) {
	// The rule is a walled garden: alias.partner.example CNAME walled.garden.example.
	// The engine answers NXDOMAIN for the asked name and logs it under the rule.
	recs := retrying("c1", "alias.partner.example.", "f30c1e5d92a7b846c0d5e1f4a9b3c7d8e2f6a0b5c4d9e8f1a2b3c4d5e6f7a8b9", moment(0, 9), timer{8, 5 * time.Minute})
	found := blockWatch(newBlockRetries(), recs)
	if len(found) == 0 || found[len(found)-1].Domain != "partner.example" {
		t.Fatalf("want the asked name's domain, got %+v", found)
	}
}

// TestClientsAndDomainsAreSeparate pins the key: one client's persistence does not
// raise another, and one domain's does not raise another.
func TestClientsAndDomainsAreSeparate(t *testing.T) {
	from := moment(0, 9)
	rule := "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103"
	recs := inOrder(
		retrying("c1", "sync.c2channel.example.", rule, from, timer{8, 5 * time.Minute}),
		retrying("c2", "sync.c2channel.example.", rule, from, timer{8, 5 * time.Minute}),
		retrying("c1", "other.partner.example.", rule, from, timer{8, 5 * time.Minute}),
		retrying("c2", "fresh.partner.example.", rule, from, timer{3, 5 * time.Minute}),
	)
	seen := map[string]bool{}
	for _, c := range blockWatch(newBlockRetries(), recs) {
		seen[c.ClientID+" "+c.Domain] = true
	}
	// c2's three attempts at fresh.partner.example raise nothing; every other series
	// is its own client-and-domain pair.
	want := map[string]bool{"c1 c2channel.example": true, "c2 c2channel.example": true, "c1 partner.example": true}
	if len(seen) != len(want) {
		t.Fatalf("raised %v, want %v", seen, want)
	}
	for k := range want {
		if !seen[k] {
			t.Errorf("pair %s was not raised; got %v", k, seen)
		}
	}
}

// TestTheQuotedRulesAreBounded pins the evidence cap: a run blocked under more rules
// than the cap quotes only the first three, distinct.
func TestTheQuotedRulesAreBounded(t *testing.T) {
	from := moment(0, 9)
	rules := []string{
		"1111111111111111111111111111111111111111111111111111111111111111",
		"2222222222222222222222222222222222222222222222222222222222222222",
		"3333333333333333333333333333333333333333333333333333333333333333",
		"4444444444444444444444444444444444444444444444444444444444444444",
	}
	var recs []Record
	for i := range 12 {
		recs = append(recs, blocked("c1", "sync.c2channel.example.", rules[i%len(rules)], from.Add(time.Duration(i)*5*time.Minute)))
	}
	found := blockWatch(newBlockRetries(), recs)
	if len(found) == 0 {
		t.Fatal("nothing raised")
	}
	quoted := found[len(found)-1].Evidence[2].Examples
	if len(quoted) != blockRetriesExamples || quoted[0] != rules[0] || quoted[2] != rules[2] {
		t.Fatalf("quoted rules %v", quoted)
	}
}

// TestAlongQuietGapEndsTheRun pins the window: after a day of quiet, yesterday's
// attempts no longer count.
func TestAlongQuietGapEndsTheRun(t *testing.T) {
	from := moment(0, 9)
	d := newBlockRetries()
	rule := "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103"
	found := blockWatch(d, retrying("c1", "sync.c2channel.example.", rule, from, timer{7, 6 * time.Minute}))
	if len(found) == 0 {
		t.Fatal("the run before the gap raised nothing")
	}
	later := from.Add(26 * time.Hour)
	for i := range 5 {
		if found := d.Observe([]Record{blocked("c1", "sync.c2channel.example.", rule, later.Add(time.Duration(i)*6*time.Minute))}, later); len(found) != 0 {
			t.Fatalf("attempt %d after a day of quiet still raised %d candidates", i, len(found))
		}
	}
}

// TestARunLongerThanTheWindowRaisesFromItsNewestAttempt pins the run cap: a run that
// outgrows the window starts again, and the finding's numbers describe the recent
// window, not a growing lifetime.
func TestARunLongerThanTheWindowRaisesFromItsNewestAttempt(t *testing.T) {
	from := moment(0, 9)
	found := blockWatch(newBlockRetries(), retrying("c1", "sync.c2channel.example.", "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103", from, timer{55, 30 * time.Minute}))
	if len(found) < 2 {
		t.Fatalf("raised %d candidates over a 27-hour run, want the finding again after the window", len(found))
	}
	last := found[len(found)-1]
	if last.FirstSeen.Before(from.Add(23 * time.Hour)) {
		t.Fatalf("first seen %v is before the window's edge; the run did not restart", last.FirstSeen)
	}
	if span := last.LastSeen.Sub(last.FirstSeen); span > 24*time.Hour {
		t.Fatalf("span %v exceeds the window", span)
	}
}

// TestConfidenceBands pins the bands: a count at twice the threshold is medium.
func TestConfidenceBands(t *testing.T) {
	from := moment(0, 9)
	rule := "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103"
	last := blockWatch(newBlockRetries(), retrying("c1", "sync.c2channel.example.", rule, from, timer{8, 5 * time.Minute}))
	if last[len(last)-1].Confidence != "low" {
		t.Errorf("confidence %s at the threshold, want low", last[len(last)-1].Confidence)
	}
	last = blockWatch(newBlockRetries(), retrying("c1", "sync.c2channel.example.", rule, from, timer{12, 5 * time.Minute}))
	if last[len(last)-1].Confidence != "medium" {
		t.Errorf("confidence %s at twice the threshold, want medium", last[len(last)-1].Confidence)
	}
}

// TestALowerThresholdRaisesOnTwoAttempts pins that the thresholds are the config's,
// not the default's.
func TestALowerThresholdRaisesOnTwoAttempts(t *testing.T) {
	cfg := BlockRetriesConfig{Enabled: true, Window: time.Hour, MinAttempts: 2, MinSpan: time.Minute}
	d := NewBlockRetries(StateFactory{MaxClients: 100, MaxDomains: 1000}, cfg)
	found := blockWatch(d, retrying("c1", "sync.c2channel.example.", "b1ae9b8db3fc9b32e673bf36d0e3a1d4f58c07a9c2e61d8340f7ba95c6e2a103", moment(0, 9), timer{2, 90 * time.Second}))
	if len(found) != 1 {
		t.Fatalf("raised %d candidates at the lower threshold, want 1", len(found))
	}
}

// TestBlockRetriesValidate pins the config bounds.
func TestBlockRetriesValidate(t *testing.T) {
	ok := DefaultBlockRetriesConfig()
	for name, cfg := range map[string]BlockRetriesConfig{
		"window too short":    {Enabled: true, Window: 30 * time.Minute, MinAttempts: 6, MinSpan: 5 * time.Minute},
		"window too long":     {Enabled: true, Window: 8 * 24 * time.Hour, MinAttempts: 6, MinSpan: 30 * time.Minute},
		"one attempt":         {Enabled: true, Window: 24 * time.Hour, MinAttempts: 1, MinSpan: 30 * time.Minute},
		"span over window":    {Enabled: true, Window: time.Hour, MinAttempts: 6, MinSpan: 2 * time.Hour},
		"span under a minute": {Enabled: true, Window: 24 * time.Hour, MinAttempts: 6, MinSpan: 30 * time.Second},
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted %+v", name, cfg)
		}
	}
	if err := ok.Validate(); err != nil {
		t.Errorf("the default config was rejected: %v", err)
	}
}

// TestBlockRetriesDescribe pins the name, version and window the finding carries.
func TestBlockRetriesDescribe(t *testing.T) {
	desc := newBlockRetries().Describe()
	if desc.Name != "block.repeated_attempts" || desc.Version != "1" || desc.Window != 24*time.Hour {
		t.Fatalf("descriptor %+v", desc)
	}
}
