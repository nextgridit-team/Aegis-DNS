package corpus

import (
	"strings"
	"testing"
	"time"
)

// TestTheSameSeedGivesTheSameCorpus pins the harness's repeatability: a
// score is only a measurement if the corpus it was measured on can be
// regenerated exactly. Two corpora from one seed must be equal record for
// record, and the globally ordered view must be equal with it.
func TestTheSameSeedGivesTheSameCorpus(t *testing.T) {
	a, b := Generate(7), Generate(7)
	if len(a.Tuning) != len(b.Tuning) || len(a.HeldOut) != len(b.HeldOut) {
		t.Fatalf("split sizes differ between identical seeds: %d+%d vs %d+%d",
			len(a.Tuning), len(a.HeldOut), len(b.Tuning), len(b.HeldOut))
	}
	for i := range a.Tuning {
		if a.Tuning[i].ID != b.Tuning[i].ID || len(a.Tuning[i].Records) != len(b.Tuning[i].Records) {
			t.Fatalf("tuning client %d differs: %s/%d vs %s/%d",
				i, a.Tuning[i].ID, len(a.Tuning[i].Records), b.Tuning[i].ID, len(b.Tuning[i].Records))
		}
		for r := range a.Tuning[i].Records {
			ra, rb := a.Tuning[i].Records[r], b.Tuning[i].Records[r]
			if ra.Name != rb.Name || ra.QType != rb.QType || ra.Rcode != rb.Rcode || !ra.At.Equal(rb.At) {
				t.Fatalf("tuning client %s record %d differs: %+v vs %+v", a.Tuning[i].ID, r, ra, rb)
			}
		}
	}
	ra, rb := a.Records(Tuning), b.Records(Tuning)
	if len(ra) != len(rb) {
		t.Fatalf("ordered views differ in length: %d vs %d", len(ra), len(rb))
	}
	for i := range ra {
		if ra[i] != rb[i] {
			t.Fatalf("ordered view record %d differs: %+v vs %+v", i, ra[i], rb[i])
		}
	}
}

// TestDifferentSeedsGiveDifferentCorpora guards against a generator that
// ignores its seed: two seeds must produce at least one different name.
func TestDifferentSeedsGiveDifferentCorpora(t *testing.T) {
	a, b := Generate(7), Generate(8)
	ra, rb := a.Records(Tuning), b.Records(Tuning)
	differ := false
	for i := 0; i < len(ra) && i < len(rb) && !differ; i++ {
		differ = ra[i].Name != rb[i].Name
	}
	if !differ {
		t.Fatal("seeds 7 and 8 produced identical tuning records")
	}
}

// TestEveryBehaviourAppearsInBothSplits pins the split's fairness: a score on
// the tuning split and a score on the held-out split must be about the same
// behaviours, or the confirmation would be vacuous.
func TestEveryBehaviourAppearsInBothSplits(t *testing.T) {
	c := Generate(7)
	for _, b := range behaviours {
		var tuning, heldOut int
		for _, cl := range c.Tuning {
			if cl.Behaviour == b.name {
				tuning++
			}
		}
		for _, cl := range c.HeldOut {
			if cl.Behaviour == b.name {
				heldOut++
			}
		}
		if tuning < 2 || heldOut < 2 {
			t.Fatalf("behaviour %s split %d+%d; want at least 2 in each split", b.name, tuning, heldOut)
		}
	}
}

// TestSplitsAreDisjoint pins the held-out set apart from the tuning set.
func TestSplitsAreDisjoint(t *testing.T) {
	c := Generate(7)
	seen := map[string]string{}
	for _, cl := range c.Tuning {
		seen[cl.ID] = "tuning"
	}
	for _, cl := range c.HeldOut {
		if where, ok := seen[cl.ID]; ok {
			t.Fatalf("client %s appears in both splits (%s and held-out)", cl.ID, where)
		}
	}
}

// TestRecordsAreOrderedAndStamped pins the feed's contract with the runtime:
// ascending ids, non-decreasing timestamps, and every record carrying the
// client identity its owner was generated with.
func TestRecordsAreOrderedAndStamped(t *testing.T) {
	c := Generate(7)
	owners := map[string]Client{}
	for _, split := range [][]Client{c.Tuning, c.HeldOut} {
		for _, cl := range split {
			owners[cl.ID] = cl
		}
	}
	for _, split := range []Split{Tuning, HeldOut} {
		recs := c.Records(split)
		if len(recs) == 0 {
			t.Fatalf("split %s has no records", split)
		}
		for i, r := range recs {
			if r.ID != int64(i+1) {
				t.Fatalf("split %s record %d has id %d, want %d", split, i, r.ID, i+1)
			}
			if i > 0 && r.At.Before(recs[i-1].At) {
				t.Fatalf("split %s record %d goes backwards in time", split, i)
			}
			owner, ok := owners[r.ClientID]
			if !ok {
				t.Fatalf("split %s record %d names unknown client %q", split, i, r.ClientID)
			}
			if r.ClientTag != owner.Tag {
				t.Fatalf("split %s record %d carries tag %q, owner has %q", split, i, r.ClientTag, owner.Tag)
			}
			// The main corpus is ordinary traffic plus the blocked names the
			// repeated-attempt behaviours ask for: a blocked record names the
			// rule that blocked it.
			if r.Action != "allow" && (r.Action != "nxdomain" || r.RuleID == "") {
				t.Fatalf("split %s record %d carries action %q rule %q, want a policy block", split, i, r.Action, r.RuleID)
			}
		}
	}
}

// TestBehaviourSignatures pins each behaviour's shape, so a refactor of the
// generator cannot silently change what a score means. Each check names the
// signal its behaviour exists to provide.
func TestBehaviourSignatures(t *testing.T) {
	c := Generate(7)
	byBehaviour := map[string][]Client{}
	for _, split := range [][]Client{c.Tuning, c.HeldOut} {
		for _, cl := range split {
			byBehaviour[cl.Behaviour] = append(byBehaviour[cl.Behaviour], cl)
		}
	}
	for _, b := range behaviours {
		clients := byBehaviour[b.name]
		if len(clients) == 0 {
			t.Fatalf("behaviour %s generated no clients", b.name)
		}
		for _, cl := range clients {
			if cl.Attack != b.attack {
				t.Fatalf("behaviour %s client %s labelled attack=%v, want %v", b.name, cl.ID, cl.Attack, b.attack)
			}
			if len(cl.Records) == 0 {
				t.Fatalf("behaviour %s client %s generated no records", b.name, cl.ID)
			}
		}
	}

	// Tunnels: many distinct high-entropy labels under ONE parent, on TXT.
	for _, cl := range byBehaviour["tunnel"] {
		parents := map[string]int{}
		distinct := map[string]bool{}
		txt := 0
		for _, r := range cl.Records {
			parts := strings.Split(strings.TrimSuffix(r.Name, "."), ".")
			parents[strings.Join(parts[len(parts)-2:], ".")]++
			distinct[r.Name] = true
			if r.QType == 16 {
				txt++
			}
		}
		if len(parents) != 1 {
			t.Fatalf("tunnel %s queried %d parents, want 1", cl.ID, len(parents))
		}
		if len(distinct) < 80 {
			t.Fatalf("tunnel %s queried %d distinct names, want at least 80", cl.ID, len(distinct))
		}
		if txt != len(cl.Records) {
			t.Fatalf("tunnel %s has %d TXT records of %d, want all", cl.ID, txt, len(cl.Records))
		}
	}

	// DGA: distinct random names, mostly NXDOMAIN.
	for _, cl := range byBehaviour["dga"] {
		distinct, nx := map[string]bool{}, 0
		for _, r := range cl.Records {
			distinct[r.Name] = true
			if r.Rcode == 3 {
				nx++
			}
		}
		if len(distinct) != len(cl.Records) {
			t.Fatalf("dga %s repeats names: %d distinct of %d", cl.ID, len(distinct), len(cl.Records))
		}
		if nx < len(cl.Records)*3/4 {
			t.Fatalf("dga %s has %d NXDOMAIN of %d, want at least 3/4", cl.ID, nx, len(cl.Records))
		}
	}

	// Beacon: one name, near-fixed intervals.
	for _, cl := range byBehaviour["beacon"] {
		names := map[string]bool{}
		for _, r := range cl.Records {
			names[r.Name] = true
		}
		if len(names) != 1 {
			t.Fatalf("beacon %s queried %d names, want 1", cl.ID, len(names))
		}
		if len(cl.Records) < 170 {
			t.Fatalf("beacon %s has %d records, want at least 170", cl.ID, len(cl.Records))
		}
		for i := 1; i < len(cl.Records); i++ {
			gap := cl.Records[i].At.Sub(cl.Records[i-1].At)
			if gap < 55*time.Second || gap > 65*time.Second {
				t.Fatalf("beacon %s gap %d at %d outside the 60s period", cl.ID, gap/time.Millisecond, i)
			}
		}
	}

	// Frequency: a high sustained rate.
	for _, cl := range byBehaviour["frequency"] {
		if len(cl.Records) < 600 {
			t.Fatalf("frequency client %s has %d records, want at least 600", cl.ID, len(cl.Records))
		}
	}

	// Breadth: many distinct labels under one parent.
	for _, cl := range byBehaviour["breadth"] {
		parents := map[string]bool{}
		distinct := map[string]bool{}
		for _, r := range cl.Records {
			parts := strings.Split(strings.TrimSuffix(r.Name, "."), ".")
			parents[strings.Join(parts[len(parts)-2:], ".")] = true
			distinct[r.Name] = true
		}
		if len(parents) != 1 || len(distinct) < 20 {
			t.Fatalf("breadth %s: %d parents, %d distinct labels", cl.ID, len(parents), len(distinct))
		}
	}

	// New destinations: a stable baseline then a burst of new names.
	for _, cl := range byBehaviour["newdest"] {
		var baseline, burst, offPattern int
		for i, r := range cl.Records {
			if i < len(cl.Records)*2/3 {
				if !strings.HasSuffix(r.Name, "example.") || strings.Contains(r.Name, "-") {
					offPattern++
				}
				baseline++
			} else if strings.Contains(r.Name, "-") {
				burst++
			}
		}
		if baseline < 50 || burst < 30 || offPattern != 0 {
			t.Fatalf("newdest %s: %d baseline, %d burst, %d off-pattern", cl.ID, baseline, burst, offPattern)
		}
	}

	// CDN: hashed distribution labels on well-known cloud hosts, repeated.
	for _, cl := range byBehaviour["cdn"] {
		distinct := map[string]bool{}
		for _, r := range cl.Records {
			distinct[r.Name] = true
			if !strings.Contains(r.Name, ".") {
				t.Fatalf("cdn %s name %q has no host structure", cl.ID, r.Name)
			}
		}
		if len(distinct) > 10 || len(distinct) < 3 {
			t.Fatalf("cdn %s queries %d distinct names, want a small fixed set", cl.ID, len(distinct))
		}
	}

	// Telemetry: several endpoints on a regular cadence.
	for _, cl := range byBehaviour["telemetry"] {
		endpoints := map[string]int{}
		for _, r := range cl.Records {
			endpoints[r.Name]++
		}
		if len(endpoints) != 4 {
			t.Fatalf("telemetry %s queries %d endpoints, want 4", cl.ID, len(endpoints))
		}
		for name, n := range endpoints {
			if n < 30 {
				t.Fatalf("telemetry %s endpoint %s queried %d times, want at least 30", cl.ID, name, n)
			}
		}
	}

	// Mail auth: TXT, MX and reversed-quad blocklist probes.
	for _, cl := range byBehaviour["mailauth"] {
		var txt, mx, blocklist int
		for _, r := range cl.Records {
			switch {
			case r.QType == 16:
				txt++
			case r.QType == 15:
				mx++
			case strings.Contains(r.Name, ".spamhaus.example.") ||
				strings.Contains(r.Name, ".barracuda.example.") ||
				strings.Contains(r.Name, ".spamcop.example."):
				parts := strings.Split(strings.TrimSuffix(r.Name, "."), ".")
				if len(parts) == 7 { // four reversed quads plus the three zone labels
					blocklist++
				}
			}
		}
		if txt < 30 || mx < 5 || blocklist < 10 {
			t.Fatalf("mailauth %s: %d TXT, %d MX, %d blocklist probes", cl.ID, txt, mx, blocklist)
		}
	}

	// Reverse DNS: arpa names, IPv6 as 32 nibble labels.
	for _, cl := range byBehaviour["reversedns"] {
		var v4, v6 int
		for _, r := range cl.Records {
			if !strings.HasSuffix(r.Name, ".arpa.") {
				t.Fatalf("reversedns %s name %q is not an arpa reverse", cl.ID, r.Name)
			}
			if strings.HasSuffix(r.Name, ".ip6.arpa.") {
				v6++
			} else {
				v4++
			}
		}
		if v4 == 0 || v6 == 0 {
			t.Fatalf("reversedns %s: %d v4, %d v6, want both", cl.ID, v4, v6)
		}
	}

	// Discovery: SRV lookups under service-prefixed labels.
	for _, cl := range byBehaviour["discovery"] {
		for _, r := range cl.Records {
			if r.QType != 33 || !strings.HasPrefix(r.Name, "_") {
				t.Fatalf("discovery %s record %q is not an SRV service lookup", cl.ID, r.Name)
			}
		}
	}

	// IDN: punycode wire labels.
	for _, cl := range byBehaviour["idn"] {
		for _, r := range cl.Records {
			if !strings.HasPrefix(r.Name, "xn--") {
				t.Fatalf("idn %s name %q is not in punycode wire form", cl.ID, r.Name)
			}
		}
	}

	// Browsing: a small ordinary set, everything answered.
	for _, cl := range byBehaviour["browsing"] {
		distinct := map[string]bool{}
		for _, r := range cl.Records {
			distinct[r.Name] = true
			if r.Rcode != 0 {
				t.Fatalf("browsing %s name %q did not resolve", cl.ID, r.Name)
			}
		}
		if len(distinct) > 8 {
			t.Fatalf("browsing %s queries %d distinct names, want at most 8", cl.ID, len(distinct))
		}
	}

	// Blocked retry: one policy-blocked name, asked for on a slow timer far past
	// the shipped threshold. Attempts are records a quiet spell apart, the same
	// spell the detector folds a stub's burst into.
	for _, cl := range byBehaviour["blockedretry"] {
		names := map[string]bool{}
		attempts := 0
		for i, r := range cl.Records {
			if r.Action != "nxdomain" || r.RuleID == "" {
				t.Fatalf("blockedretry %s record %q is not a policy block", cl.ID, r.Name)
			}
			names[r.Name] = true
			if i == 0 || r.At.Sub(cl.Records[i-1].At) >= 45*time.Second {
				attempts++
			}
		}
		if len(names) != 1 {
			t.Fatalf("blockedretry %s queried %d names, want 1", cl.ID, len(names))
		}
		if attempts < 30 {
			t.Fatalf("blockedretry %s made %d attempts, want at least 30", cl.ID, attempts)
		}
	}

	// Ad-blocked: the same policy blocks, but the page refreshes only a few
	// times, and every burst is a stub's, inside one quiet spell.
	for _, cl := range byBehaviour["adblocked"] {
		bursts, inside := 0, 0
		for i, r := range cl.Records {
			if r.Action != "nxdomain" || r.RuleID == "" {
				t.Fatalf("adblocked %s record %q is not a policy block", cl.ID, r.Name)
			}
			if i == 0 || r.At.Sub(cl.Records[i-1].At) >= 5*time.Minute {
				bursts++
			} else {
				inside++
			}
		}
		if bursts > 5 {
			t.Fatalf("adblocked %s refreshed %d times, want at most 5", cl.ID, bursts)
		}
		if inside == 0 {
			t.Fatalf("adblocked %s has no burst records", cl.ID)
		}
	}
}

// The time budget that limits the corpus. The measurement every detector change quotes, 60
// corpora, must finish in under a minute on one core of a laptop, with all the detectors that
// docs/design/detection.md describes registered.
const (
	budgetTime      = time.Minute
	budgetCorpora   = 60
	budgetDetectors = 8
	// budgetPerRecord is what one detector may take for one record. BenchmarkScorePerRecord in
	// test/detection/eval gave 1.37 microseconds on a busy desktop core on 2026-12-22, with
	// seven detectors. This is twice 1.2, which leaves room for a slower detector, because a
	// laptop's core is assumed to be half as fast.
	budgetPerRecord = 2400 * time.Nanosecond

	maxRecords = int(budgetTime / (budgetCorpora * budgetDetectors * budgetPerRecord))
)

// TestTheCorpusStaysSmallEnoughToScoreQuickly pins the corpus to its time budget. To raise the
// limit, measure again and change the number that moved; never drop a behaviour to get under it.
func TestTheCorpusStaysSmallEnoughToScoreQuickly(t *testing.T) {
	if total := Generate(7).Total(); total > maxRecords {
		t.Fatalf("corpus has %d records, and the time budget allows %d", total, maxRecords)
	}
}

// TestSplitHelpers pins the split accessor's total order.
func TestSplitHelpers(t *testing.T) {
	c := Generate(7)
	if c.Split("no-such-split") != nil {
		t.Fatal("unknown split returned clients")
	}
	if len(c.Records(Tuning)) == 0 || len(c.Records(HeldOut)) == 0 {
		t.Fatal("a named split returned no records")
	}
}

// TestRecordsAtTheSameMomentKeepTheirOrder pins the order generated times do not reach, because
// they never meet: by client, and within a client as recorded.
func TestRecordsAtTheSameMomentKeepTheirOrder(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	c := &Corpus{}
	for _, id := range []string{"b", "a"} {
		c.Tuning = append(c.Tuning, Client{ID: id, Records: records([]query{
			{name: id + "1", at: at}, {name: id + "2", at: at}, {name: id + "0", at: at.Add(-time.Second)},
		})})
	}
	var got []string
	for _, r := range c.Records(Tuning) {
		got = append(got, r.Name)
	}
	if want := "b0 a0 b1 b2 a1 a2"; strings.Join(got, " ") != want {
		t.Fatalf("order %v, want %s", got, want)
	}
}
