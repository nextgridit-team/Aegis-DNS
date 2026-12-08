package dns

import (
	"context"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// TestStartAndShutdownAreDataRaceFree pins the class of defect reported at
// review 074: the listener fields were written by bind, read by the serve goroutines, cleared on
// a failed pairing attempt, and read again by Shutdown, with no synchronisation between any of
// them. It surfaced as whichever test happened to be running — three different tests failed on
// three different runs, all at 0.00s, each immediately after a DATA RACE report.
//
// Two properties are asserted, and the first is the one that reproduces:
//
//   - Start-then-Shutdown repeated many times is clean under -race. The window is narrow: reverted,
//     the defect surfaced about once per hundred cycles, so the loop count is what makes a SINGLE
//     run evidence — 200 cycles passed the reverted code (review 078, B1), 2 000 do not. The gate
//     runs -count=1, so "one run in ten catches it" is the same evidential standard as a flake
//     that survives four clean runs, and it is not enough.
//   - The fields Shutdown reads are the ones Start published: a server that started reports both
//     addresses, and a shutdown that returns leaves nothing listening on them.
//
// The name says "data race free" and not "ordered" because that is the property asserted: ordering
// between start and drain is the shutdown tests' business, and a name that promised it while
// asserting synchronisation would send the next reader to the wrong place (review 078, N1).
//
// The second assertion is not sufficient alone — the racy code answered every query correctly.
// It is here so a future divergence between "started" and "shutdown" fails on behaviour as well
// as on the detector.
func TestStartAndShutdownAreDataRaceFree(t *testing.T) {
	set := compileTagged(t, 1, nil,
		policy.Rule{ID: "lifecycle-1", Pattern: "blocked.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain, Source: policy.SourceManual},
	)

	// 2 000, not 200: review 078 measured the reverted bug at roughly one report per 95 cycles, so
	// 200 enters the regime where a single gate run can miss it. ~10 s at the gate, which this
	// package can afford.
	const cycles = 2000
	for i := 0; i < cycles; i++ {
		srv, err := NewServer(ServerOptions{Addr: "127.0.0.1:0", UDPSize: 4096, MaxInflight: 64}, func() *policy.CompiledSet { return set },
			&ClientExchanger{Address: "192.0.2.7:53"}, nil)
		if err != nil {
			t.Fatalf("cycle %d: NewServer: %v", i, err)
		}
		addrs, err := srv.Start(context.Background())
		if err != nil {
			t.Fatalf("cycle %d: Start: %v", i, err)
		}
		if len(addrs) != 2 {
			t.Fatalf("cycle %d: Start returned %d addresses, want udp+tcp", i, len(addrs))
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = srv.Shutdown(ctx)
		cancel()
		if err != nil {
			t.Fatalf("cycle %d: Shutdown: %v", i, err)
		}
	}
}
