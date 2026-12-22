package policy

import (
	"fmt"
	"testing"
	"time"
)

// Preview is what an operator reads before deciding a block, so these tests pin the two
// numbers the decision rests on: matched_queries counts queries (a sample's Hits), and the
// preview says when the window was cut rather than presenting a lower bound as a total.

func previewSet(t *testing.T) *CompiledSet {
	t.Helper()
	set, err := Compile(CompileSpec{
		Generation: 1, Compiler: "test", CompiledAt: time.Now().UTC(),
		Rules: []Rule{{ID: "r1", Source: SourceManual, Pattern: "preview.example", Match: MatchSubdomains, Action: ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return set
}

// TestPreviewCountsQueriesNotGroups: a sample stands for as many queries as its Hits, so
// matched_queries and the per-client hit count sum queries, and one group queried many
// times counts that many times.
func TestPreviewCountsQueriesNotGroups(t *testing.T) {
	set := previewSet(t)
	w := ImpactWindow{Hours: 24, Samples: []QuerySample{
		{Name: "a.preview.example", QType: 1, ClientID: "c1", Hits: 7},
		{Name: "b.preview.example", QType: 1, ClientID: "c1", Hits: 3},
		{Name: "c.preview.example", QType: 1, ClientID: "c2", Hits: 1},
	}}
	out := Preview(set, w)
	if out.MatchedQueries != 11 {
		t.Fatalf("matched_queries = %d, want 11 (7+3+1 queries, not 3 groups)", out.MatchedQueries)
	}
	if out.AffectedClients != 2 {
		t.Fatalf("affected_clients = %d, want 2", out.AffectedClients)
	}
	if len(out.TopClients) != 2 || out.TopClients[0].ClientID != "c1" || out.TopClients[0].Hits24h != 10 {
		t.Fatalf("top clients = %+v, want c1 with 10 hits first", out.TopClients)
	}
}

// TestPreviewSaysWhenTheWindowWasTruncated is the flag's contract: a window larger than
// PreviewMaxSamples is cut to the bound and the preview says so, because every count it
// reports is then a lower bound; a window at the bound is whole and must not say so.
func TestPreviewSaysWhenTheWindowWasTruncated(t *testing.T) {
	set := previewSet(t)
	samples := make([]QuerySample, PreviewMaxSamples+1)
	for i := range samples {
		samples[i] = QuerySample{
			Name: fmt.Sprintf("n%d.preview.example", i), QType: 1, ClientID: "c1", Hits: 1,
		}
	}
	out := Preview(set, ImpactWindow{Hours: 24, Samples: samples})
	if !out.HistoryTruncated {
		t.Fatal("history_truncated = false for a window larger than the sample bound")
	}
	if out.MatchedQueries != PreviewMaxSamples {
		t.Fatalf("matched_queries = %d, want the bound's %d", out.MatchedQueries, PreviewMaxSamples)
	}

	out = Preview(set, ImpactWindow{Hours: 24, Samples: samples[:PreviewMaxSamples]})
	if out.HistoryTruncated {
		t.Fatal("history_truncated = true for a window exactly at the bound")
	}
	if out.MatchedQueries != PreviewMaxSamples {
		t.Fatalf("matched_queries = %d, want %d", out.MatchedQueries, PreviewMaxSamples)
	}
}

// BenchmarkPreview measures the replay at its documented bound: PreviewMaxSamples samples,
// one rule that matches, -benchmem. The bound exists so a preview cannot turn into a table
// scan; this benchmark is the number that says what the bound costs.
func BenchmarkPreview(b *testing.B) {
	set, err := Compile(CompileSpec{
		Generation: 1, Compiler: "bench", CompiledAt: time.Now().UTC(),
		Rules: []Rule{{ID: "r1", Source: SourceManual, Pattern: "preview.example", Match: MatchSubdomains, Action: ActionNXDomain}},
	})
	if err != nil {
		b.Fatalf("compile: %v", err)
	}
	samples := make([]QuerySample, PreviewMaxSamples)
	for i := range samples {
		samples[i] = QuerySample{
			Name: fmt.Sprintf("n%d.preview.example", i), QType: 1, ClientID: "c1", Hits: 1,
		}
	}
	w := ImpactWindow{Hours: 24, Samples: samples}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if out := Preview(set, w); out.MatchedQueries != PreviewMaxSamples {
			b.Fatalf("matched_queries = %d, want %d", out.MatchedQueries, PreviewMaxSamples)
		}
	}
}
