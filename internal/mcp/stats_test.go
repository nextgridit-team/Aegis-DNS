package mcp

// The MCP server is a second face on one service layer, not a second implementation. This test
// holds the only property that makes that true for stats: the tool returns exactly what the
// service returned, byte for byte, for the same request. A tool that recomputed the aggregate
// - even correctly - would fail on any field whose type or ordering it did not reproduce.

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

func TestStatsToolIsTheServiceAnswer(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		if _, err := f.store.RecordQuery(ctx, storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: "c1", Name: "tracker.example", QType: 1,
			Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}

	var tool *tool
	for _, tl := range Catalog() {
		if tl.Name == "queries.stats" {
			tool = tl
		}
	}
	if tool == nil {
		t.Fatal("no queries.stats tool in the catalog")
	}

	got, err := tool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{"window":"15m"}`))
	if err != nil {
		t.Fatalf("queries.stats: %v", err)
	}
	want, err := f.svcs.Queries.Stats(f.ctx(t, "admin"), app.StatsFilter{Window: 15 * time.Minute})
	if err != nil {
		t.Fatalf("service stats: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the tool answered something other than the service:\n tool    %#v\n service %#v", got, want)
	}
}

// TestStatsToolArgumentsAreTheServiceFilter ties the tool's argument names to the filter it
// builds, so a renamed field cannot silently stop filtering.
func TestStatsToolArgumentsAreTheServiceFilter(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, name := range []string{"one.example", "two.example"} {
		if _, err := f.store.RecordQuery(ctx, storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: "c-" + name, Name: name, QType: 1,
			Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	var tool *tool
	for _, tl := range Catalog() {
		if tl.Name == "queries.stats" {
			tool = tl
		}
	}
	raw := json.RawMessage(`{"client_id":"c-one.example"}`)
	got, err := tool.Call(f.ctx(t, "admin"), f.svcs, raw)
	if err != nil {
		t.Fatalf("queries.stats: %v", err)
	}
	want, err := f.svcs.Queries.Stats(f.ctx(t, "admin"), app.StatsFilter{ClientID: "c-one.example"})
	if err != nil {
		t.Fatalf("service stats: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("client_id was not carried into the filter:\n tool    %#v\n service %#v", got, want)
	}
}

// TestStatsToolNamesTheWireField is the field name: the same filter had two names — `until` in
// the tool, `to` in the query string — so an agent that learned one face got an unbounded end
// silently from the other. One name now, and it is the wire's.
func TestStatsToolNamesTheWireField(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 3; i++ {
		if _, err := f.store.RecordQuery(ctx, storage.QueryRow{
			At: now.Add(-time.Duration(i) * time.Minute), ClientID: "c1", Name: "one.example",
			QType: 1, Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	var tool *tool
	for _, tl := range Catalog() {
		if tl.Name == "queries.stats" {
			tool = tl
		}
	}
	if tool == nil {
		t.Fatal("no queries.stats tool in the catalog")
	}
	props, _ := tool.Schema["properties"].(map[string]any)
	if _, ok := props["to"]; !ok {
		t.Fatalf("schema has no `to`; keys: %v", keysOf(props))
	}
	if _, ok := props["until"]; ok {
		t.Fatal("schema still advertises `until` for a filter the wire calls `to`")
	}

	from, to := now.Add(-2*time.Minute), now
	raw := json.RawMessage(`{"from":"` + from.Format(time.RFC3339) + `","to":"` + to.Format(time.RFC3339) + `"}`)
	got, err := tool.Call(f.ctx(t, "admin"), f.svcs, raw)
	if err != nil {
		t.Fatalf("queries.stats with from/to: %v", err)
	}
	want, err := f.svcs.Queries.Stats(f.ctx(t, "admin"), app.StatsFilter{From: from, To: to})
	if err != nil {
		t.Fatalf("service stats: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("`to` did not bound the window:\n tool    %#v\n service %#v", got, want)
	}
	// And the old name is refused rather than ignored: a silently dropped bound is how the
	// mismatch went unnoticed in the first place.
	if _, err := tool.Call(f.ctx(t, "admin"), f.svcs, json.RawMessage(`{"until":"`+to.Format(time.RFC3339)+`"}`)); err == nil {
		t.Fatal("the tool accepted `until`, a bound it would have ignored")
	}
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestStatsToolCarriesTheClientTagFilter is the tag spelling on MCP: the argument the
// schema declares is the filter the service layer sees, so the two faces cannot answer
// differently about the same client.
func TestStatsToolCarriesTheClientTagFilter(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, r := range []struct{ client, tag, name string }{
		{"tv", "media", "one.example"},
		{"tv", "media", "one.example"},
		{"laptop", "staff", "two.example"},
	} {
		if _, err := f.store.RecordQuery(ctx, storage.QueryRow{
			At: now.Add(-time.Minute), ClientID: r.client, ClientTag: r.tag, Name: r.name, QType: 1,
			Action: "nxdomain", Generation: 1,
		}); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	var tool *tool
	for _, tl := range Catalog() {
		if tl.Name == "queries.stats" {
			tool = tl
		}
	}
	raw := json.RawMessage(`{"client_tag":"media"}`)
	got, err := tool.Call(f.ctx(t, "admin"), f.svcs, raw)
	if err != nil {
		t.Fatalf("queries.stats: %v", err)
	}
	want, err := f.svcs.Queries.Stats(f.ctx(t, "admin"), app.StatsFilter{ClientTag: "media"})
	if err != nil {
		t.Fatalf("service stats: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("client_tag was not carried into the filter:\n tool    %#v\n service %#v", got, want)
	}
	if want.Total != 2 || want.Blocked != 2 {
		t.Fatalf("stats(tag media) = total %d, blocked %d; want the tv rows only (2/2)", want.Total, want.Blocked)
	}
}
