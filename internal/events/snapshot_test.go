package events

import (
	"runtime"
	"sync"
	"testing"
)

// TestSnapshotIsOneInstant holds the property a caller needs to tell a gap from a publish: the
// events a snapshot returns and the newest sequence it reports belong to the same read. Taken
// separately they drift, and a caller comparing the two sees events it was never missing.
//
// The ring is large enough to hold everything published, so nothing here is truncated and the
// invariant is exact: after a cursor below the oldest event, the number of events returned must
// equal the newest sequence reported.
func TestSnapshotIsOneInstant(t *testing.T) {
	const (
		publishers = 4
		perWriter  = 500
		publishes  = publishers * perWriter
	)
	bus := NewBus(4 * publishes)

	var wg sync.WaitGroup
	all := make(chan struct{})
	wg.Add(publishers)
	for w := 0; w < publishers; w++ {
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if _, err := bus.Publish("policy.expired", map[string]any{"w": w, "n": i}); err != nil {
					t.Errorf("publish: %v", err)
					return
				}
			}
		}(w)
	}
	go func() {
		wg.Wait()
		close(all)
	}()

	checked := 0
	for {
		evs, latest, truncated := bus.Snapshot(0)
		if truncated {
			t.Fatalf("a cursor below the oldest retained event was reported as truncated")
		}
		if uint64(len(evs)) != latest {
			t.Fatalf("snapshot returned %d events and reported latest %d: the two came from different reads",
				len(evs), latest)
		}
		checked++
		select {
		case <-all:
			// The writers are done, but `latest` above was read before they were: a snapshot taken
			// just as the last publish landed is a correct snapshot, so the final count is read
			// again rather than compared against a reading that may predate the last event. The
			// invariant above already held for every snapshot under load, which is the property
			// this test exists for; this is the tail check, not the proof.
			_, final, truncated := bus.Snapshot(0)
			if truncated {
				t.Fatalf("a cursor below the oldest retained event was reported as truncated")
			}
			if final != publishes {
				t.Fatalf("latest = %d after %d publishes", final, publishes)
			}
			if checked < 10 {
				t.Fatalf("only %d snapshots observed; the check did not overlap the publisher", checked)
			}
			return
		default:
		}
		runtime.Gosched()
	}
}
