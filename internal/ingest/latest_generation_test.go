package ingest

// A truncated candidate in the snapshot directory is what an interrupted publisher leaves
// behind, and it is exactly the moment an operator reads /api/v1/status. The resolver refuses
// such a file and keeps serving the generation before it, so the management plane must report
// that older generation rather than fail on the newest file it cannot decode.

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestLatestGenerationSkipsATruncatedCandidate: the newest file does not decode, so the newest
// decodable generation is reported and no error is returned.
func TestLatestGenerationSkipsATruncatedCandidate(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	c := h.compiler()

	info, err := c.Compile(ctx)
	if err != nil {
		t.Fatalf("baseline compile: %v", err)
	}
	if info.Generation == 0 {
		t.Fatal("baseline compile published generation 0")
	}

	// A publisher interrupted mid-write: the file exists under a valid name and holds half an
	// envelope.
	bad := filepath.Join(h.dir, "snapshot-00000000000000000099.json")
	if err := os.WriteFile(bad, []byte(`{"format_version": 1, "generation": 99, "rules": [`), 0o644); err != nil {
		t.Fatalf("write truncated candidate: %v", err)
	}

	got, err := c.LatestGeneration(ctx)
	if err != nil {
		t.Fatalf("LatestGeneration failed on a directory whose newest file is truncated: %v", err)
	}
	if got.Generation != info.Generation {
		t.Fatalf("LatestGeneration = generation %d, want the last readable one, %d",
			got.Generation, info.Generation)
	}

	// Removing the partial file changes nothing: it was never the answer.
	if err := os.Remove(bad); err != nil {
		t.Fatalf("remove truncated candidate: %v", err)
	}
	after, err := c.LatestGeneration(ctx)
	if err != nil || after.Generation != info.Generation {
		t.Fatalf("after removing the partial file: generation %d, err %v; want %d, nil",
			after.Generation, err, info.Generation)
	}
}

// TestLatestGenerationReportsTheNewestErrorWhenNothingDecodes: when every candidate is
// unreadable there is no generation to report, so the decode error is returned rather than a
// silent zero that reads as "nothing was ever published".
func TestLatestGenerationReportsTheNewestErrorWhenNothingDecodes(t *testing.T) {
	h := newCompileHarness(t)
	c := h.compiler()

	bad := filepath.Join(h.dir, "snapshot-00000000000000000099.json")
	if err := os.WriteFile(bad, []byte(`{"format_version": 1,`), 0o644); err != nil {
		t.Fatalf("write truncated candidate: %v", err)
	}

	got, err := c.LatestGeneration(context.Background())
	if err == nil {
		t.Fatalf("LatestGeneration reported generation %d and no error for an unreadable directory",
			got.Generation)
	}
}
