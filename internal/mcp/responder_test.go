package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestResponderReachesNoAdminRouteOverMCP is the scope-boundary guard on the MCP face. A respond
// credential is offered the tools it can use and refused every admin route; removing the scope
// check in filterTools, or the one in the service layer behind these calls, lets one through.
func TestResponderReachesNoAdminRouteOverMCP(t *testing.T) {
	f := newFixture(t)
	f.server.opts.StdioToken = ""

	ts := httptest.NewServer(f.server.HTTPHandler())
	t.Cleanup(ts.Close)
	sess := connectHTTP(t, ts.URL, &http.Client{Transport: &bearerTransport{token: f.tokens["respond"]}})
	ctx := context.Background()

	listed, err := sess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	offered := map[string]bool{}
	for _, tl := range listed.Tools {
		offered[tl.Name] = true
	}
	// policies.create is offered: a temporary create is a respond operation.
	if !offered["policies.create"] {
		t.Errorf("responder was not offered policies.create")
	}
	for _, name := range []string{"rules.revert", "policies.update", "feeds.create"} {
		if offered[name] {
			t.Errorf("responder was offered admin tool %q", name)
		}
	}

	adminCalls := []struct {
		tool string
		args map[string]any
	}{
		{tool: "rules.revert", args: map[string]any{"generation": 1}},
		{tool: "policies.update", args: map[string]any{"id": "pol_x", "name": "x", "mode": "enforce", "rules": []map[string]any{{"pattern": "x.example.test", "match": "exact", "action": "nxdomain"}}}},
		{tool: "feeds.create", args: map[string]any{"name": "x", "url": "http://127.0.0.1/x"}},
	}
	for _, c := range adminCalls {
		res := call(t, sess, c.tool, c.args)
		if !res.IsError {
			t.Errorf("responder called admin tool %q and was not refused: %+v", c.tool, res.Content)
			continue
		}
		if text := contentText(t, res); !strings.Contains(text, "forbidden") {
			t.Errorf("refusal for %q = %q, want a forbidden error", c.tool, text)
		}
	}
}

// contentText is the text of a tool result's first content block.
func contentText(t *testing.T, res *sdk.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		return ""
	}
	text, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		return ""
	}
	return text.Text
}
