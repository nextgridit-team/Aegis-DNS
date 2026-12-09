package mcp

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

	doc, err := readOpenAPIDialectDoc("../../docs/openapi.json")
	if err != nil {
		t.Fatalf("%v", err)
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

// openAPIDialectDoc is the slice of docs/openapi.json this test reads: the FeedSpec dialect enum.
type openAPIDialectDoc struct {
	Components struct {
		Schemas map[string]struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"schemas"`
	} `json:"components"`
}

// readOpenAPIDialectDoc reads a document and refuses a repeated key before decoding it. A plain
// decoder keeps the last value, so a document with two "schemas" objects would advertise the enum
// from whichever copy came last while a person reading the file hit the first.
func readOpenAPIDialectDoc(path string) (openAPIDialectDoc, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return openAPIDialectDoc{}, err
	}
	var doc openAPIDialectDoc
	if err := decodeDocument(path, raw, &doc); err != nil {
		return openAPIDialectDoc{}, err
	}
	return doc, nil
}

// TestDialectDocRefusesARepeatedKey proves the dialect read is guarded: a document with "schemas"
// written twice is refused instead of decoding the last copy, so removing jsonkeys.Reject from the
// read fails here.
func TestDialectDocRefusesARepeatedKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openapi.json")
	raw := []byte(`{"components":{"schemas":{},"schemas":{"FeedSpec":{}}}}`)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write doc: %v", err)
	}
	_, err := readOpenAPIDialectDoc(path)
	if err == nil {
		t.Fatal(`an openapi document with a repeated "schemas" key decoded: the enum would come from the last-wins copy`)
	}
	for _, want := range []string{`"schemas"`, "appears twice"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err.Error(), want)
		}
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
