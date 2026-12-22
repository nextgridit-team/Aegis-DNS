package eval

import (
	"context"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/detection"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
	"github.com/nextgridit-team/aegis-dns/test/detection/corpus"
)

// TestTheCorpusBecomesFindings runs the shipped detectors over the held-out split the way a
// deployment does: rows in a store, one pass after another. An attack that goes on for hours must
// be one finding that updates.
func TestTheCorpusBecomesFindings(t *testing.T) {
	ctx, c := context.Background(), corpus.Generate(7)
	store, err := storage.Open(ctx, t.TempDir()+"/aegis.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	rt := &detection.Runtime{
		Rows: store, Cursor: store, Findings: store, Detectors: Detectors(),
		Config: detection.DefaultConfig(), Now: func() time.Time { return now },
	}
	records := c.Records(corpus.HeldOut)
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
