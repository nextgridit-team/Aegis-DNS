package eval

import (
	"reflect"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/test/detection/corpus"
)

// fixtureDetector is a detector whose judgement is a predicate over records:
// it raises one candidate per record whose client it decides to name. Its
// purpose is to make the scorer's arithmetic checkable — a real detector's
// correctness is its own change's problem, not the harness's.
type fixtureDetector struct {
	name    string
	version string
	window  time.Duration
	// judge reports whether this detector names the client behind one
	// record. It receives the record, so predicates can be about names,
	// rcodes or timing.
	judge func(detection.Record) bool
	// verbose makes the fixture raise one candidate per matching RECORD
	// instead of one per matching client, to pin that scores collapse
	// candidates per client.
	verbose bool
}

func (f *fixtureDetector) Describe() detection.Descriptor {
	return detection.Descriptor{Name: f.name, Version: f.version, Window: f.window}
}

func (f *fixtureDetector) Observe(batch []detection.Record, _ time.Time) []detection.Candidate {
	named := map[string]bool{}
	var out []detection.Candidate
	for _, r := range batch {
		if !f.judge(r) {
			continue
		}
		if !f.verbose && named[r.ClientID] {
			continue
		}
		named[r.ClientID] = true
		out = append(out, detection.Candidate{
			ClientID:  r.ClientID,
			Domain:    r.Name,
			FirstSeen: r.At,
			LastSeen:  r.At,
		})
	}
	return out
}

func (f *fixtureDetector) Structures() []detection.Structure { return nil }

// splitTotals returns how many attack and benign clients one split holds.
func splitTotals(t *testing.T, c *corpus.Corpus, split corpus.Split) (attack, benign int) {
	t.Helper()
	for _, cl := range c.Split(split) {
		if cl.Attack {
			attack++
		} else {
			benign++
		}
	}
	return attack, benign
}

// TestAScorerCountsHitsPerClient pins the unit of measurement: one hit per
// client, however many candidates name that client. A verbose detector that
// raises one candidate per record must score exactly like its quiet twin.
func TestAScorerCountsHitsPerClient(t *testing.T) {
	c := corpus.Generate(7)
	attack, benign := splitTotals(t, c, corpus.Tuning)
	everything := func(detection.Record) bool { return true }
	quiet := &fixtureDetector{name: "fixture.everything", version: "1", judge: everything}
	verbose := &fixtureDetector{name: "fixture.everything", version: "1", judge: everything, verbose: true}

	q := Run(c, corpus.Tuning, quiet, 500)
	v := Run(c, corpus.Tuning, verbose, 500)
	if q.TruePositives != attack || q.FalsePositives != benign || q.FalseNegatives != 0 {
		t.Fatalf("quiet scores TP=%d FP=%d FN=%d; split has %d attack, %d benign",
			q.TruePositives, q.FalsePositives, q.FalseNegatives, attack, benign)
	}
	if v.TruePositives != q.TruePositives || v.FalsePositives != q.FalsePositives || v.FalseNegatives != q.FalseNegatives {
		t.Fatalf("verbose scores TP=%d FP=%d FN=%d differ from quiet %d/%d/%d",
			v.TruePositives, v.FalsePositives, v.FalseNegatives, q.TruePositives, q.FalsePositives, q.FalseNegatives)
	}
	if v.Candidates <= v.TruePositives+v.FalsePositives {
		t.Fatalf("verbose detector raised %d candidates for %d hits; the fixture is wrong", v.Candidates, v.TruePositives+v.FalsePositives)
	}
	pairs := 0
	for _, b := range q.Behaviours {
		pairs += b.Subjects
	}
	if q.Subjects != pairs || pairs < q.TruePositives+q.FalsePositives || pairs >= q.Candidates {
		t.Fatalf("%d pairs, %d over the behaviours, of %d candidates", q.Subjects, pairs, q.Candidates)
	}
	// Precision is the attack share of all clients, because this detector
	// names everyone; recall is 1 because it misses no attack client.
	if want := float64(attack) / float64(attack+benign); q.Precision != want {
		t.Fatalf("everything-detector precision=%f, want %f (the attack share of the split)", q.Precision, want)
	}
	if q.Recall != 1 {
		t.Fatalf("everything-detector recall=%f, want 1", q.Recall)
	}
}

// TestASilentDetectorScoresZeroWithFullMisses pins the empty side: a
// detector that never fires has no false positives, every attack client is
// a false negative, and the ratios stay defined.
func TestASilentDetectorScoresZeroWithFullMisses(t *testing.T) {
	c := corpus.Generate(7)
	attack, _ := splitTotals(t, c, corpus.HeldOut)
	never := &fixtureDetector{name: "fixture.silent", version: "1", judge: func(detection.Record) bool { return false }}
	s := Run(c, corpus.HeldOut, never, 500)
	if s.TruePositives != 0 || s.FalsePositives != 0 || s.FalseNegatives != attack {
		t.Fatalf("silent detector scored TP=%d FP=%d FN=%d; split has %d attack clients",
			s.TruePositives, s.FalsePositives, s.FalseNegatives, attack)
	}
	if s.Recall != 0 {
		t.Fatalf("silent detector recall=%f, want 0", s.Recall)
	}
}

// TestAShapedDetectorScoresItsShape pins that a detector judging a real
// signal in the corpus lands between the two extremes: the corpus's TXT
// lookups come from tunnels (attack) and from mail authentication (benign),
// so a TXT-shaped detector must hit both classes — true positives and false
// positives from the same predicate.
func TestAShapedDetectorScoresItsShape(t *testing.T) {
	c := corpus.Generate(7)
	txt := &fixtureDetector{
		name:    "fixture.txt_shape",
		version: "1",
		judge:   func(r detection.Record) bool { return r.QType == 16 },
	}
	s := Run(c, corpus.Tuning, txt, 500)
	// Tuning holds 3 tunnels and 3 mail-auth clients (4+... 3 of each with
	// the 2-of-5 held-out rule), so a TXT-shaped detector hits exactly
	// those six clients: 3 true positives, 3 false positives.
	if s.TruePositives != 3 || s.FalsePositives != 3 {
		t.Fatalf("txt-shaped detector scored TP=%d FP=%d, want 3 and 3 (tunnels and mail auth)",
			s.TruePositives, s.FalsePositives)
	}
	wantPrecision := 3.0 / 6.0
	if s.Precision != wantPrecision {
		t.Fatalf("precision=%f, want %f", s.Precision, wantPrecision)
	}
	attack, _ := splitTotals(t, c, corpus.Tuning)
	if s.FalseNegatives != attack-3 {
		t.Fatalf("false negatives=%d, want %d (every attack client but the tunnels)", s.FalseNegatives, attack-3)
	}
}

// TestSplitsAreScoredApart pins held-out isolation: scoring the tuning split
// feeds the detector only tuning clients, and the held-out split only
// held-out clients — no detector instance sees both.
func TestSplitsAreScoredApart(t *testing.T) {
	c := corpus.Generate(7)
	tuning := map[string]bool{}
	heldOut := map[string]bool{}
	for _, cl := range c.Tuning {
		tuning[cl.ID] = true
	}
	for _, cl := range c.HeldOut {
		heldOut[cl.ID] = true
	}

	seen := map[string]string{}
	watch := &fixtureDetector{
		name:    "fixture.watching",
		version: "1",
		judge: func(r detection.Record) bool {
			switch {
			case tuning[r.ClientID]:
				seen[r.ClientID] = "tuning"
			case heldOut[r.ClientID]:
				seen[r.ClientID] = "held-out"
			}
			return false
		},
	}
	Run(c, corpus.Tuning, watch, 500)
	for id, where := range seen {
		if where != "tuning" {
			t.Fatalf("scoring the tuning split showed held-out client %s", id)
		}
	}
	seen = map[string]string{}
	Run(c, corpus.HeldOut, watch, 500)
	for id, where := range seen {
		if where != "held-out" {
			t.Fatalf("scoring the held-out split showed tuning client %s", id)
		}
	}
}

// TestBatchSizeDoesNotMoveAScore pins the feed's contract: the same records
// reach the detector whatever the batch size, so a detector's score may
// depend on its records but not on how the harness chunked them.
func TestBatchSizeDoesNotMoveAScore(t *testing.T) {
	c := corpus.Generate(7)
	txt := func() detection.Detector {
		return &fixtureDetector{
			name: "fixture.txt_shape", version: "1",
			judge: func(r detection.Record) bool { return r.QType == 16 },
		}
	}
	for _, batch := range []int{1, 7, 500, 100000} {
		s := Run(c, corpus.HeldOut, txt(), batch)
		if s.TruePositives != 2 || s.FalsePositives != 2 {
			t.Fatalf("batch %d moved the score: TP=%d FP=%d, want 2 and 2 (held-out tunnels and mail auth)",
				batch, s.TruePositives, s.FalsePositives)
		}
	}
}

// TestRunAllOrdersRowsBySplitThenDetector pins the command's row order: one
// row per detector per split, tuning first and the unseen shapes last.
func TestRunAllOrdersRowsBySplitThenDetector(t *testing.T) {
	c := corpus.Generate(7)
	silent := func(detection.Record) bool { return false }
	rows := RunAll(c, func() []detection.Detector {
		return []detection.Detector{
			&fixtureDetector{name: "fixture.a", version: "1", judge: silent},
			&fixtureDetector{name: "fixture.b", version: "1", judge: silent},
		}
	}, 500)
	want := []string{
		"tuning|fixture.a", "tuning|fixture.b",
		"held-out|fixture.a", "held-out|fixture.b",
		"challenge|fixture.a", "challenge|fixture.b",
		"history|fixture.a", "history|fixture.b",
	}
	got := make([]string, len(rows))
	for i, r := range rows {
		got[i] = r.Split + "|" + r.Detector
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RunAll rows %v, want %v", got, want)
	}
	for _, r := range rows {
		if r.Version != "1" || r.WindowSeconds != 0 {
			t.Fatalf("row %s carries the wrong descriptor echoes: version=%q window=%d", r.Detector, r.Version, r.WindowSeconds)
		}
	}
}

// TestRunAllScoresLikeRun pins that sharing one split's records between the detectors changes no
// score: each row is what the detector gets when it is run alone.
func TestRunAllScoresLikeRun(t *testing.T) {
	c := corpus.Generate(7)
	rows := RunAll(c, Detectors, 500)
	for _, split := range Splits() {
		for _, d := range Detectors() {
			if alone := Run(c, split, d, 500); !reflect.DeepEqual(rows[0], alone) {
				t.Errorf("%s on %s: %+v together, %+v alone", alone.Detector, split, rows[0], alone)
			}
			rows = rows[1:]
		}
	}
}

// TestRunAllBuildsFreshDetectorsPerSplit pins split isolation for detectors
// that keep state: each split is fed to instances no other split has touched.
func TestRunAllBuildsFreshDetectorsPerSplit(t *testing.T) {
	c := corpus.Generate(7)
	var clientsSeen []map[string]bool
	RunAll(c, func() []detection.Detector {
		seen := map[string]bool{}
		clientsSeen = append(clientsSeen, seen)
		return []detection.Detector{&fixtureDetector{name: "fixture.memory", version: "1", judge: func(r detection.Record) bool {
			seen[r.ClientID] = true
			return false
		}}}
	}, 500)
	if len(clientsSeen) != len(Splits()) {
		t.Fatalf("the registry was called %d times for %d splits", len(clientsSeen), len(Splits()))
	}
	for i, split := range Splits() {
		if len(clientsSeen[i]) != len(c.Split(split)) {
			t.Fatalf("the instance scored on %s saw %d clients, the split has %d", split, len(clientsSeen[i]), len(c.Split(split)))
		}
	}
}

// TestBehaviourScoresAccountForEveryClient pins the breakdown to the split:
// it covers every client once and its named counts add up to the hits.
func TestBehaviourScoresAccountForEveryClient(t *testing.T) {
	c := corpus.Generate(7)
	txt := &fixtureDetector{name: "fixture.txt_shape", version: "1", judge: func(r detection.Record) bool { return r.QType == 16 }}
	s := Run(c, corpus.Tuning, txt, 500)
	named, clients := map[string]int{}, 0
	for _, b := range s.Behaviours {
		clients += b.Clients
		if b.Named > 0 {
			named[b.Name] = b.Named
		}
	}
	if want := map[string]int{"tunnel": 3, "mailauth": 3}; !reflect.DeepEqual(named, want) {
		t.Fatalf("named behaviours %v, want %v", named, want)
	}
	if clients != len(c.Tuning) {
		t.Fatalf("the breakdown covers %d clients, the split has %d", clients, len(c.Tuning))
	}
}

// TestDescriptorEchoesCarry pins that a score names the code that produced
// it: the detector's own name, version and window, not the harness's guess.
func TestDescriptorEchoesCarry(t *testing.T) {
	c := corpus.Generate(7)
	d := &fixtureDetector{name: "fixture.echo", version: "9", window: time.Hour, judge: func(detection.Record) bool { return false }}
	s := Run(c, corpus.Tuning, d, 500)
	if s.Detector != "fixture.echo" || s.Version != "9" || s.WindowSeconds != 3600 {
		t.Fatalf("score echoes detector=%q version=%q window=%d", s.Detector, s.Version, s.WindowSeconds)
	}
}

// TestRunSeedsAddsCorporaUp pins the total to the single-corpus scores it sums.
func TestRunSeedsAddsCorporaUp(t *testing.T) {
	total := RunSeeds(7, 2, Detectors, 500)
	a, b := RunAll(corpus.Generate(7), Detectors, 500), RunAll(corpus.Generate(8), Detectors, 500)
	if len(total) == 0 || len(total) != len(a) {
		t.Fatalf("%d total rows, want %d", len(total), len(a))
	}
	for i, s := range total {
		if s.TruePositives != a[i].TruePositives+b[i].TruePositives ||
			s.FalsePositives != a[i].FalsePositives+b[i].FalsePositives ||
			s.Behaviours[0].Clients != 2*a[i].Behaviours[0].Clients {
			t.Fatalf("row %d is not the sum of its corpora: %+v", i, s)
		}
	}
}

// TestShippedDetectorsKeepTheirMeasuredBehaviour is the regression floor for the shipped
// defaults: what each detector was built to find stays found, and the main corpus's
// look-alikes stay unnamed. The other splits are reported by the command, not pinned.
func TestShippedDetectorsKeepTheirMeasuredBehaviour(t *testing.T) {
	built := map[string]string{"entropy.subdomain_labels": "tunnel", "dga.nxdomain_run": "dga", "beacon.fixed_interval": "beacon", "tunnel.label_shape": "tunnel", "breadth.parent_labels": "breadth", "frequency.client_rate": "frequency"}
	// Its learning time is longer than the splits pinned here; see TestNewDestinationsAreFound.
	built["destination.new_for_client"] = ""
	for _, s := range RunSeeds(7, 10, Detectors, 500) {
		target, known := built[s.Detector]
		if !known {
			t.Errorf("%s is registered but this test does not say what it finds", s.Detector)
		}
		if s.Split != string(corpus.Tuning) && s.Split != string(corpus.HeldOut) {
			continue
		}
		if s.FalsePositives != 0 {
			t.Errorf("%s names %d benign clients on %s", s.Detector, s.FalsePositives, s.Split)
		}
		for _, b := range s.Behaviours {
			if b.Name == target && b.Named != b.Clients {
				t.Errorf("%s names %d of %d %s clients on %s", s.Detector, b.Named, b.Clients, target, s.Split)
			}
		}
	}
}

// BenchmarkScorePerRecord is the cost of one record for one detector, with generating the corpus
// included. The corpus's size limit is derived from it.
func BenchmarkScorePerRecord(b *testing.B) {
	records := corpus.Generate(7).Total() * len(Detectors())
	for b.Loop() {
		RunSeeds(7, 2, Detectors, 500)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*2*records), "ns/record")
}
