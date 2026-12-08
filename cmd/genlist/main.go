//go:build proof

// genlist writes the criterion-7 synthetic blocklist: n lines of
// "0.0.0.0 host<i>.block.example", in index order, nothing else.
//
// It exists so the scale baseline is reproducible from the repository rather than only from the
// proof instrument that happens to live outside it (review 070, N2): the fixture is what the RSS
// and wall-time numbers are measured on, and a number whose input cannot be regenerated is not a
// baseline. It is byte-identical to the generator inside the measurement harness — the same line,
// the same order, the same trailing newline — which is what lets a digest measured with one be
// compared with the other.
//
// Not part of the shipped binary: the proof tag keeps it out of `go build ./...`.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strconv"
)

func main() {
	n := flag.Int("n", 1000000, "number of entries")
	out := flag.String("o", "", "output file (default stdout)")
	flag.Parse()

	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	var closeFn func() error
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(os.Stderr, "genlist:", err)
			os.Exit(1)
		}
		w = bufio.NewWriterSize(f, 1<<20)
		closeFn = f.Close
	}

	line := make([]byte, 0, 64)
	for i := 0; i < *n; i++ {
		line = line[:0]
		line = append(line, "0.0.0.0 host"...)
		line = strconv.AppendInt(line, int64(i), 10)
		line = append(line, ".block.example\n"...)
		if _, err := w.Write(line); err != nil {
			fmt.Fprintln(os.Stderr, "genlist:", err)
			os.Exit(1)
		}
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "genlist:", err)
		os.Exit(1)
	}
	if closeFn != nil {
		if err := closeFn(); err != nil {
			fmt.Fprintln(os.Stderr, "genlist:", err)
			os.Exit(1)
		}
	}
}
