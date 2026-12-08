package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

// RevertRuleset restores a whole compiled rule set to a prior generation.
//
// It does not rewrite history and it does not copy the old file over the live one: it reads
// the requested generation, recompiles its rules into a NEW generation (so the data plane's
// loader accepts it and the generation stays monotonic) and publishes that. The result is a
// forward commit whose content equals the old generation — which is what makes a revert
// observable as an ordinary publication, and what lets an operator revert the revert.
func (c *Compiler) RevertRuleset(ctx context.Context, generation uint64) (CompileResult, error) {
	unlock, err := c.lock()
	if err != nil {
		return CompileResult{}, err
	}
	defer unlock()

	if generation == 0 {
		return CompileResult{}, errors.New("ingest: revert to generation 0: there is no such generation")
	}
	path := filepath.Join(c.dir, fmt.Sprintf("snapshot-%020d.json", generation))
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return CompileResult{}, fmt.Errorf("ingest: revert to generation %d: no such generation", generation)
		}
		return CompileResult{}, fmt.Errorf("ingest: read generation %d: %w", generation, err)
	}
	var file policy.SnapshotFile
	if err := json.Unmarshal(body, &file); err != nil {
		return CompileResult{}, fmt.Errorf("ingest: decode generation %d: %w", generation, err)
	}

	_, liveGen, err := c.live(ctx)
	if err != nil {
		return CompileResult{}, err
	}
	if liveGen == 0 {
		liveGen = generation
	}
	next := liveGen + 1
	set, err := policy.Compile(policy.CompileSpec{
		Generation: next,
		Compiler:   c.compiler,
		CompiledAt: c.now(),
		Rules:      file.Set.Rules,
		Tags:       c.tags,
	})
	if err != nil {
		return CompileResult{}, fmt.Errorf("ingest: compile revert: %w", err)
	}

	written, err := c.write(ctx, set, nil)
	if err != nil {
		return CompileResult{}, err
	}
	return CompileResult{
		Generation:  written,
		Rules:       len(set.Rules),
		ContentHash: set.ContentHash,
		Sources:     nil,
		Refused:     "",
		Unchanged:   false,
	}, nil
}

// GenerationInfo describes one published generation without loading it into an engine.
type GenerationInfo struct {
	Generation  uint64      `json:"generation"`
	Rules       int         `json:"rules"`
	ContentHash policy.Hash `json:"content_hash,omitempty"`
	WrittenAt   string      `json:"written_at,omitempty"`
	Compiler    string      `json:"compiler,omitempty"`
}

// Generation reads one generation's envelope. It is how the publish status surface reports
// what is actually on disk rather than what a process remembers writing.
func (c *Compiler) Generation(ctx context.Context, generation uint64) (GenerationInfo, error) {
	path := filepath.Join(c.dir, fmt.Sprintf("snapshot-%020d.json", generation))
	body, err := os.ReadFile(path)
	if err != nil {
		return GenerationInfo{}, err
	}
	var file policy.SnapshotFile
	if err := json.Unmarshal(body, &file); err != nil {
		return GenerationInfo{}, err
	}
	return GenerationInfo{
		Generation:  file.Set.Generation,
		Rules:       len(file.Set.Rules),
		ContentHash: file.Set.ContentHash,
		WrittenAt:   file.WrittenAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		Compiler:    file.Compiler,
	}, nil
}

// RulesAt returns the rules a published generation carries. A dry run compares them to the
// live generation without publishing or touching the engine.
func (c *Compiler) RulesAt(ctx context.Context, generation uint64) ([]policy.Rule, error) {
	path := filepath.Join(c.dir, fmt.Sprintf("snapshot-%020d.json", generation))
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file policy.SnapshotFile
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, err
	}
	return file.Set.Rules, nil
}

// LatestGeneration reports the highest generation present in the snapshot directory.
func (c *Compiler) LatestGeneration(ctx context.Context) (GenerationInfo, error) {
	gen, err := nextGeneration(c.dir)
	if err != nil {
		return GenerationInfo{}, err
	}
	if gen == 0 {
		return GenerationInfo{}, nil
	}
	return c.Generation(ctx, gen)
}

// SnapshotDir reports the directory this compiler publishes into, so the API can render it
// without a second configuration path.
func (c *Compiler) SnapshotDir() string { return c.dir }
