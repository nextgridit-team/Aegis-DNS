package eval

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
	"github.com/nextgridit-team/aegis-dns/test/detection/corpus"
)

// deployment returns a store and the shipped detectors reading from it. run records queries and
// makes one pass after another over them.
func deployment(t *testing.T) (*storage.Store, func([]detection.Record)) {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	rt := &detection.Runtime{
		Rows: store, Cursor: store, Findings: store, Detectors: Detectors(),
		Config: detection.DefaultConfig(), Now: func() time.Time { return now },
	}
	return store, func(records []detection.Record) {
		t.Helper()
		for len(records) > 0 {
			n := min(200, len(records))
			rows := make([]storage.QueryRow, n)
			for i, r := range records[:n] {
				rows[i] = storage.QueryRow{At: r.At, ClientID: r.ClientID, ClientTag: r.ClientTag, Name: r.Name, QType: r.QType, Rcode: r.Rcode, Action: r.Action}
			}
			if _, err := store.RecordQueries(ctx, rows); err != nil {
				t.Fatal(err)
			}
			now, records = rows[n-1].At, records[n:]
			if err := rt.Tick(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestTheCorpusBecomesFindings runs the shipped detectors over the held-out split the way a
// deployment does: rows in a store, one pass after another. An attack that goes on for hours must
// be one finding that updates.
func TestTheCorpusBecomesFindings(t *testing.T) {
	ctx, c := context.Background(), corpus.Generate(7)
	store, run := deployment(t)
	run(c.Records(corpus.HeldOut))
	behaviour := map[string]string{"entropy.subdomain_labels": "tunnel", "dga.nxdomain_run": "dga", "beacon.fixed_interval": "beacon", "breadth.parent_labels": "breadth", "tunnel.label_shape": "tunnel"}
	for detector, attack := range behaviour {
		for _, cl := range c.Split(corpus.HeldOut) {
			found, err := store.ListFindings(ctx, storage.FindingFilter{Detector: detector, ClientID: cl.ID})
			if err != nil {
				t.Fatal(err)
			}
			if cl.Behaviour != attack {
				if len(found) != 0 {
					t.Errorf("%s stored %d findings about a %s client", detector, len(found), cl.Behaviour)
				}
				continue
			}
			if len(found) != 1 || found[0].Occurrences < 2 || found[0].Status != storage.FindingOpen || len(found[0].Evidence) == 0 {
				t.Errorf("%s stored %+v about a %s client, want one open finding that was updated", detector, found, attack)
			}
		}
	}
}

// TestMarkedLookAlikesStayQuiet runs the challenge split, whose ordinary clients include ones the
// detectors name. Halfway an operator answers every finding about an ordinary client. Closed,
// those that go on come back; marked, they do not. The attacks' findings are the same either way.
func TestMarkedLookAlikesStayQuiet(t *testing.T) {
	ctx, c := context.Background(), corpus.Generate(7)
	attack := map[string]bool{}
	for _, cl := range c.Split(corpus.Challenge) {
		attack[cl.ID] = cl.Attack
	}
	records := c.Records(corpus.Challenge)
	answers := map[string]func(*storage.Store, storage.FindingRow) error{
		"close": func(s *storage.Store, f storage.FindingRow) error {
			_, err := s.SetFindingStatus(ctx, f.ID, storage.FindingClosed, f.LastSeen)
			return err
		},
		"mark": func(s *storage.Store, f storage.FindingRow) error {
			_, _, err := s.MarkFindingExpected(ctx, storage.FindingMark{ID: "exp_" + f.ID, FindingID: f.ID, Note: "known",
				MarkedAt: f.LastSeen, ExpiresAt: f.LastSeen.Add(24 * time.Hour)})
			return err
		},
	}
	// live returns the live findings about attacks, by key, and about ordinary clients.
	live := func(s *storage.Store) (attacks map[string]int, ordinary []storage.FindingRow) {
		rows, err := s.ListFindings(ctx, storage.FindingFilter{Limit: 500})
		if err != nil {
			t.Fatal(err)
		}
		attacks = map[string]int{}
		for _, f := range rows {
			switch {
			case f.Status == storage.FindingClosed:
			case attack[f.ClientID]:
				attacks[f.Detector+" "+f.ClientID+" "+f.Domain] = f.Occurrences
			default:
				ordinary = append(ordinary, f)
			}
		}
		return attacks, ordinary
	}
	attacks, back := map[string]map[string]int{}, map[string]int{}
	answered := map[string]map[string]string{"close": {}, "mark": {}}
	for name, answer := range answers {
		store, run := deployment(t)
		run(records[:len(records)/2])
		_, ordinary := live(store)
		for _, f := range ordinary {
			if err := answer(store, f); err != nil {
				t.Fatal(err)
			}
			answered[name][f.Detector+f.ClientID+f.Domain] = f.Severity
		}
		run(records[len(records)/2:])
		attacks[name], ordinary = live(store)
		for _, f := range ordinary {
			if severity, ok := answered[name][f.Detector+f.ClientID+f.Domain]; ok {
				back[name]++
				if name == "mark" && f.Severity == severity {
					t.Errorf("%s about %s came back at %s", f.Detector, f.ClientID, f.Severity)
				}
			}
		}
	}
	t.Logf("%d findings about ordinary clients answered; %d came back after a close, %d after a mark; %d live findings about attacks",
		len(answered["mark"]), back["close"], back["mark"], len(attacks["mark"]))
	if back["close"] == 0 {
		t.Error("no closed finding came back, so this shows nothing")
	}
	if len(attacks["mark"]) == 0 || !maps.Equal(attacks["mark"], attacks["close"]) {
		t.Errorf("the marks changed the findings about attacks:\n%v\n%v", attacks["close"], attacks["mark"])
	}
}
