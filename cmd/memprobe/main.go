//go:build proof

// memprobe measures criterion 7's two numbers — wall time and the live heap left behind by
// policy.Compile — on the fixture cmd/genlist writes, through the real ingest path.
//
// It exists because the live-heap figure is what "met" means for criterion 7 (D71), and a met
// verdict resting on a number no successor can re-derive is the defect the M1 record was re-cut
// for. Everything below is the shipped code: the hosts adapter produces the
// entries, storage.ApplySync writes them, ingest.BuildRules does the dedupe and winner selection,
// and policy.Compile does the compile and the digest. What this file adds is the fixture seeding
// and the memory read-out, so the series is re-runnable from the repository alone.
//
//	go run -tags proof ./cmd/genlist -n 1000000 -o /tmp/list.hosts
//	go run -tags proof ./cmd/memprobe -seed -list /tmp/list.hosts -db /tmp/memprobe.db
//	go run -tags proof ./cmd/memprobe -db /tmp/memprobe.db
//
// Seeding is a separate process on purpose. VmHWM is per-process and cannot be reset, so a probe
// that seeded its own million rows and then measured would report the seed's high-water mark as the
// compile's — a number that is larger than the truth and, worse, larger for a reason the criterion
// is not about.
//
// The database is created fresh at -db and must not exist: seeding a million rows over a stale one
// would measure a different set. Report the printed line verbatim when quoting a number.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/config"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// hwm reads this process's peak resident set size. VmHWM is the kernel's own high-water mark, so it
// captures the transient allocations a Go-side MemStats read would miss — which is the whole point,
// since the peak is churn and the churn is exactly what the collector reclaims before a read-out.
func hwm() int64 {
	body, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			f := strings.Fields(line)
			if len(f) > 1 {
				v, _ := strconv.ParseInt(f[1], 10, 64)
				return v // kB
			}
		}
	}
	return 0
}

func seed(ctx context.Context, dbPath, listPath string) (*storage.Store, int64) {
	if _, err := os.Stat(dbPath); err == nil {
		fmt.Fprintf(os.Stderr, "memprobe: %s exists; seeding measures the fixture only on a fresh database\n", dbPath)
		os.Exit(2)
	}
	body, err := os.ReadFile(listPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}
	st, err := storage.Open(ctx, dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}
	if err := st.Migrate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}
	// D56: every feed carries a licence, local ones included. This fixture is operator-supplied.
	feed, err := st.CreateFeed(ctx, storage.NewFeed{
		Name:         "memprobe-fixture",
		Format:       storage.FormatHosts,
		URL:          "file://" + listPath,
		License:      "operator-supplied",
		AckBy:        "cmd/memprobe",
		Class:        "ads",
		RefreshEvery: 24 * time.Hour,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}
	// The same adapter the fetch path uses, over the same bytes: if the fixture and the adapter
	// disagree, the entry count in the report is where it shows.
	adapter := intelligence.NewHosts(bytes.NewReader(body), intelligence.Source{ID: fmt.Sprint(feed.ID), Serial: "memprobe"})
	var entries []storage.Entry
	for {
		e, err := adapter.Next()
		if err != nil {
			break // io.EOF, or a terminated scan: the counts below report both
		}
		entries = append(entries, storage.Entry{
			Pattern:      e.Pattern,
			Match:        e.Match.String(),
			Action:       e.Action.String(),
			Sink:         e.Sink,
			SourceSerial: e.Serial,
		})
	}
	digest := sha256.Sum256(body)
	res, err := st.ApplySync(ctx, feed.ID, storage.SyncInput{
		Digest:    fmt.Sprintf("sha256:%x", digest),
		Entries:   entries,
		DropCount: adapter.Drops().Total(),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}
	fmt.Printf("SEED entries=%d written=%d deleted=%d drops=%d bytes=%d\n",
		len(entries), res.EntriesWritten, res.EntriesDeleted, adapter.Drops().Total(), len(body))
	return st, feed.ID
}

func main() {
	list := flag.String("list", "", "hosts-format fixture written by cmd/genlist")
	db := flag.String("db", "", "sqlite database to create and seed (must not exist)")
	dir := flag.String("dir", "", "directory for the compiled snapshot (optional; unused here)")
	seedOnly := flag.Bool("seed", false, "seed the database from -list and exit (run this in its own process)")
	flag.Parse()
	if *db == "" {
		fmt.Fprintln(os.Stderr, "memprobe: need -db; see the header for the two commands")
		os.Exit(2)
	}
	ctx := context.Background()
	if *seedOnly {
		if *list == "" {
			fmt.Fprintln(os.Stderr, "memprobe: -seed needs -list")
			os.Exit(2)
		}
		seed(ctx, *db, *list)
		return
	}
	st, err := storage.Open(ctx, *db)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}
	// Migrate is idempotent and sets the handle's ready flag; a reader process still has to call it
	// even though the seeding process already brought the schema up (storage guards every query
	// behind that flag rather than probing for tables on each call).
	if err := st.Migrate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}

	// BuildRules is the real mapping: dedupe by (pattern, match), winner by feed, content-derived
	// ids (D64). A probe that hand-built []policy.Rule would measure the compiler on a set the
	// product never produces.
	rules, _, err := ingest.NewCompiler(st, *dir, "memprobe", config.ClientIdentity{}, nil).BuildRules(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	start := time.Now()
	set, err := policy.Compile(policy.CompileSpec{Generation: 1, Compiler: "memprobe", Rules: rules})
	dur := time.Since(start)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memprobe:", err)
		os.Exit(1)
	}
	peak := hwm()

	// Keep the result and the input alive across the read-out and collect first: what remains
	// then is what a serving process would be holding, not what a lucky pause left uncollected.
	runtime.KeepAlive(rules)
	runtime.KeepAlive(set)
	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	gogc := os.Getenv("GOGC")
	if gogc == "" {
		gogc = "default(100)"
	}
	fmt.Printf("RESULT rules=%d gogc=%s compile=%s peak_hwm=%.1fMiB live=%.1fMiB inuse=%.1fMiB total_alloc=%.1fMiB hash=%s\n",
		len(set.Rules), gogc, dur.Round(time.Millisecond), float64(peak)/1024,
		float64(after.HeapAlloc)/(1<<20), float64(after.HeapInuse)/(1<<20),
		float64(after.TotalAlloc)/(1<<20), fmt.Sprintf("%x", set.ContentHash)[:12])
}
