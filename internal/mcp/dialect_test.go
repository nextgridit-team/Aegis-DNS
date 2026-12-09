package mcp

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
)

// TestFeedDialectFacesAgree holds the two faces of the same field to one list. The MCP tool
// catalogue and docs/openapi.json both advertise the shapes feeds.create accepts; the parsers
// in internal/intelligence are the authority, and a face that named a shape with no parser
// would promise a registration this build then cannot sync.
func TestFeedDialectFacesAgree(t *testing.T) {
	var create *tool
	for _, tl := range Catalog() {
		if tl.Name == "feeds.create" {
			create = tl
		}
	}
	if create == nil {
		t.Fatal("feeds.create is not in the catalogue")
	}
	props, ok := create.Schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("feeds.create schema has no properties object: %T", create.Schema["properties"])
	}
	dialect, ok := props["dialect"].(map[string]any)
	if !ok {
		t.Fatalf("feeds.create has no dialect property: %v", props)
	}
	enum, ok := dialect["enum"].([]string)
	if !ok {
		t.Fatalf("dialect enum is %T, want []string", dialect["enum"])
	}
	if !slices.Equal(enum, intelligence.Dialects) {
		t.Fatalf("MCP dialect enum = %v, parsers are %v", enum, intelligence.Dialects)
	}

	raw, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		t.Fatalf("read docs/openapi.json: %v", err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum []string `json:"enum"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("docs/openapi.json is not valid JSON: %v", err)
	}
	spec, ok := doc.Components.Schemas["FeedSpec"]
	if !ok {
		t.Fatal("docs/openapi.json declares no FeedSpec schema")
	}
	specEnum := spec.Properties["dialect"].Enum
	if !slices.Equal(specEnum, intelligence.Dialects) {
		t.Fatalf("openapi FeedSpec dialect enum = %v, parsers are %v", specEnum, intelligence.Dialects)
	}
}

// TestFeedsCreateRefusesUnparseableDialect proves the refusal reaches an MCP caller too: the
// tool is a thin adapter over the service, so the same registration rule answers both faces,
// and nothing is stored under the refused name.
func TestFeedsCreateRefusesUnparseableDialect(t *testing.T) {
	f := newFixture(t)
	f.server.opts.StdioToken = f.tokens["admin"]
	sess := connectStdio(t, f.server, nil)

	res := call(t, sess, "feeds.create", map[string]any{
		"name": "mcp-dial", "url": "http://127.0.0.1:1/hosts.txt", "dialect": "bogus",
		"category": "ads", "refresh_every": "24h", "license": "CC0",
		"terms_url": "https://example.com/terms", "ack_by": "agent:test",
	})
	if !res.IsError {
		t.Fatalf("feeds.create accepted dialect=bogus: %v", body(t, res))
	}
	errBody, _ := body(t, res)["error"].(map[string]any)
	if errBody["code"] != app.CodeInvalidArgument {
		t.Fatalf("code = %v, want %v", errBody["code"], app.CodeInvalidArgument)
	}
	if errBody["field"] != "dialect" {
		t.Fatalf("field = %v, want dialect", errBody["field"])
	}

	feeds, err := f.store.ListFeeds(context.Background())
	if err != nil {
		t.Fatalf("list feeds: %v", err)
	}
	for _, feed := range feeds {
		if feed.Name == "mcp-dial" || string(feed.Format) == "bogus" {
			t.Fatalf("a refused MCP create stored feed %q with dialect %q", feed.Name, feed.Format)
		}
	}
}
