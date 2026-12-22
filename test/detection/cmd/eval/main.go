// Command eval scores the registered detectors against the labelled
// synthetic corpus and prints per-detector true and false positives.
//
//	go run ./test/detection/cmd/eval                 # human-readable
//	go run ./test/detection/cmd/eval --json           # machine-readable
//	go run ./test/detection/cmd/eval --seed 7 --batch 500
//	go run ./test/detection/cmd/eval --seeds 60       # totals over 60 corpora
//
// It reads no clock beyond the corpus's own timestamps, touches no store
// and no network, and finishes in well under a minute. See
// test/detection/README.md for the corpus format and how to read the
// result — including what a synthetic score does not prove.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/nextgridit-team/aegis-dns/test/detection/corpus"
	"github.com/nextgridit-team/aegis-dns/test/detection/eval"
)

func main() {
	seed := flag.Int64("seed", 7, "corpus seed: the same seed regenerates the same corpus")
	seeds := flag.Int("seeds", 1, "how many corpora to add up, from --seed upward")
	batch := flag.Int("batch", 500, "records per Observe call, mirroring the runtime's pass shape")
	asJSON := flag.Bool("json", false, "print one machine-readable JSON object instead of the table")
	flag.Parse()

	if *seeds < 1 {
		_, _ = fmt.Fprintln(os.Stderr, "eval: --seeds must be at least 1")
		os.Exit(2)
	}

	c := corpus.Generate(*seed)
	var scores []eval.Score
	if *seeds == 1 {
		scores = eval.RunAll(c, eval.Detectors, *batch)
	} else {
		scores = eval.RunSeeds(*seed, *seeds, eval.Detectors, *batch)
	}

	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(report{Seed: *seed, Seeds: *seeds, Corpus: c.String(), Detectors: scores}); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "eval:", err)
			os.Exit(1)
		}
		return
	}

	_, _ = fmt.Printf("corpus %s\n", c)
	if *seeds > 1 {
		_, _ = fmt.Printf("totals over %d corpora, seeds %d to %d\n", *seeds, *seed, *seed+int64(*seeds)-1)
	}
	if len(scores) == 0 {
		_, _ = fmt.Println("no detectors registered for evaluation; a detector registers itself in")
		_, _ = fmt.Println("test/detection/eval/detectors.go when it lands")
		return
	}
	split := ""
	for _, s := range scores {
		if s.Split != split { // new split block, tuning first
			split = s.Split
			_, _ = fmt.Printf("\n%s split\n", split)
		}
		printScore(s)
	}
}

// printScore writes one detector's row for one split, then the behaviours it
// named and the benign clients among them.
func printScore(s eval.Score) {
	_, _ = fmt.Printf("  %-26s v%-4s window=%-6s TP=%-3d FP=%-3d FN=%-3d candidates=%-4d precision=%.2f recall=%.2f\n",
		s.Detector, s.Version, time.Duration(s.WindowSeconds)*time.Second,
		s.TruePositives, s.FalsePositives, s.FalseNegatives, s.Candidates, s.Precision, s.Recall)
	for _, b := range s.Behaviours {
		if b.Named == 0 {
			continue
		}
		kind := "benign"
		if b.Attack {
			kind = "attack"
		}
		_, _ = fmt.Printf("    named %d/%d %s (%s)\n", b.Named, b.Clients, b.Name, kind)
	}
	for _, id := range s.FalsePositiveClients {
		_, _ = fmt.Printf("    false positive: %s\n", id)
	}
}

// report is the machine-readable output: the first seed and how many were
// added up, the first corpus's summary line, and one row per detector per split.
type report struct {
	Seed      int64        `json:"seed"`
	Seeds     int          `json:"seeds"`
	Corpus    string       `json:"corpus"`
	Detectors []eval.Score `json:"detectors"`
}
