// Command eval scores the registered detectors against the labelled
// synthetic corpus and prints per-detector true and false positives.
//
//	go run ./test/detection/cmd/eval                 # human-readable
//	go run ./test/detection/cmd/eval --json           # machine-readable
//	go run ./test/detection/cmd/eval --seed 7 --batch 500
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
	batch := flag.Int("batch", 500, "records per Observe call, mirroring the runtime's pass shape")
	asJSON := flag.Bool("json", false, "print one machine-readable JSON object instead of the table")
	flag.Parse()

	c := corpus.Generate(*seed)
	detectors := eval.Detectors()
	scores := eval.RunAll(c, detectors, *batch)

	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(report{Seed: *seed, Corpus: c.String(), Detectors: scores}); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "eval:", err)
			os.Exit(1)
		}
		return
	}

	_, _ = fmt.Printf("corpus %s\n", c)
	if len(detectors) == 0 {
		_, _ = fmt.Println("no detectors registered for evaluation; the harness ships ahead of its first detector —")
		_, _ = fmt.Println("a detector registers itself in test/detection/eval/detectors.go when it lands")
		return
	}
	for i, s := range scores {
		if i%len(detectors) == 0 { // new split block, tuning first
			_, _ = fmt.Println()
			if s.Split == string(corpus.Tuning) {
				_, _ = fmt.Println("tuning split")
			} else {
				_, _ = fmt.Println("held-out split")
			}
		}
		_, _ = fmt.Printf("  %-24s v%-4s window=%-6s TP=%-3d FP=%-3d FN=%-3d candidates=%-4d precision=%.2f recall=%.2f\n",
			s.Detector, s.Version, time.Duration(s.WindowSeconds)*time.Second,
			s.TruePositives, s.FalsePositives, s.FalseNegatives, s.Candidates, s.Precision, s.Recall)
		for _, id := range s.FalsePositiveClients {
			_, _ = fmt.Printf("    false positive: %s\n", id)
		}
	}
}

// report is the machine-readable output: the seed that regenerates the
// corpus, the corpus summary line, and one row per detector per split.
type report struct {
	Seed      int64        `json:"seed"`
	Corpus    string       `json:"corpus"`
	Detectors []eval.Score `json:"detectors"`
}
