//go:build proof

package main

// Snapshot generator for the criterion-1 proof: compiles one blocking rule and writes
// it in the loader's envelope. Throwaway tool, not part of the shipped binary.
//
// -scope and -tags exist for the M1.5 scoped-policy proofs: a rule may be scoped to
// client tags, and a scoped rule only compiles against a tag universe that contains
// them, so the writer has to say both.
//
//	go run -tags proof ./cmd/gensnap -scope staff -tags staff,guest DIR 7

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

func main() {
	scope := flag.String("scope", "", "comma-separated client tags the generated rule is scoped to")
	tags := flag.String("tags", "", "comma-separated tag universe the file is compiled against (default: -scope)")
	flag.Parse()

	if flag.NArg() < 2 {
		fmt.Println("usage: gensnap [-scope t1,t2] [-tags t1,t2,t3] <dir> <generation>")
		os.Exit(2)
	}
	dir, gen := flag.Arg(0), flag.Arg(1)
	generation, err := strconv.ParseUint(gen, 10, 64)
	if err != nil {
		fmt.Fprintln(os.Stderr, "generation must be a decimal number:", err)
		os.Exit(2)
	}

	var scoped []string
	if *scope != "" {
		scoped = strings.Split(*scope, ",")
	}
	var universe []string
	for _, t := range strings.Split(*tags, ",") {
		if t != "" {
			universe = append(universe, t)
		}
	}
	if len(universe) == 0 {
		universe = scoped
	}

	set, err := policy.Compile(policy.CompileSpec{
		Generation: generation,
		Compiler:   "0.1.0",
		Rules: []policy.Rule{{
			ID:      "block-blocked-test",
			Pattern: "blocked.test",
			Match:   policy.MatchSubdomains,
			Action:  policy.ActionNXDomain,
			Source:  policy.SourceManual,
			Clients: scoped,
		}},
		Tags: universe,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "compile:", err)
		os.Exit(1)
	}

	env := policy.SnapshotFile{
		// FormatVersion 2 is the one this build reads (D38(d)): 1 carries no client scope.
		FormatVersion: 2,
		Compiler:      "0.1.0",
		WrittenAt:     time.Now().UTC(),
		Set:           *set,
	}
	b, err := json.Marshal(env)
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal:", err)
		os.Exit(1)
	}
	// The loader only ever reads snapshot-<20 digits>.json (loader.go snapshotName).
	// Writing the bare argument made the shortest path to evidence a manual rename.
	path := fmt.Sprintf("%s/snapshot-%020d.json", dir, generation)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "write:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", path)
}
