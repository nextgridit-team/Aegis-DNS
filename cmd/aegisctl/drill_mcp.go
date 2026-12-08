package main

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// The MCP half of the drill. It speaks the protocol over a real STDIO pipe to a second
// aegisd on the same scratch state, with a read-only credential: the criterion is about
// what a client sees on the surface, so a call into the handler in this process would
// prove the handler and not the surface.
//
// The sidecar is the same shipped binary. Its background tickers are pushed out to an
// hour so two processes never race to announce an expiry on one database: the sweep's
// exactly-once claim is durable and would survive the race, but a drill that raced it
// would be measuring the race. It binds no query-log socket and no shared listener, and
// it is stopped with the rest of the instance in the same teardown.

// startMCP starts the sidecar and returns a live client session plus a closer. The sidecar
// is the same shipped binary and binds its own HTTP listener like the management plane, so
// it is handed 127.0.0.1:0 too: two aegisd processes on one drill would otherwise need two
// hand-picked numbers. Nothing dials that listener (the client speaks STDIO), so the address
// is learned only to report it and to have the teardown check it.
func (d *drill) startMCP(ctx context.Context) (*sdk.ClientSession, func(), error) {
	args := []string{
		"-addr", listenArg(d.opts.mcpAddr),
		"-db", filepath.Join(d.runDir, "aegis.db"),
		"-snapshot-dir", filepath.Join(d.runDir, "snapshots"),
		"-query-log-socket", "",
		"-expiry-interval", "1h",
		"-stale-interval", "1h",
		"-mcp-stdio",
		"-mcp-token", d.reader.secret,
		"-log-level", "info",
	}
	pipe, err := d.spawnStdio("aegisd-mcp", filepath.Join(d.opts.binDir, "aegisd"), args...)
	if err != nil {
		return nil, nil, fmt.Errorf("criterion 6: start MCP sidecar: %w", err)
	}
	// Its "aegisd serving ... addr=" line goes to stderr, which spawnStdio redirects into
	// aegisd-mcp.log, so the same report the management plane writes is readable here.
	if err := d.learnAddr(ctx, "aegisd-mcp", reportMgmtServing, 1, &d.mcpAddr, d.opts.mcpAddr); err != nil {
		_ = pipe.Close()
		return nil, nil, fmt.Errorf("criterion 6: %w", err)
	}
	d.rep.line("setup", "MCP sidecar bound %s (%s); the client speaks STDIO", d.mcpAddr, addrSource(d.opts.mcpAddr))
	tr := &sdk.IOTransport{Reader: pipe.r, Writer: pipe.w}
	cl := sdk.NewClient(&sdk.Implementation{Name: "aegisctl-drill", Version: "0"}, nil)
	sess, err := cl.Connect(ctx, tr, nil)
	if err != nil {
		_ = pipe.Close()
		return nil, nil, fmt.Errorf("criterion 6: MCP handshake: %w", err)
	}
	return sess, func() {
		_ = sess.Close()
		_ = pipe.Close()
	}, nil
}

// toolSet is the tool names a session is offered.
type toolSet map[string]bool

func (t toolSet) has(name string) bool { return t[name] }

// mcpInventory lists what the server offers and renders the open prompt. Everything here
// is a protocol call: tools/list, prompts/list, prompts/get.
func mcpInventory(ctx context.Context, sess *sdk.ClientSession) (toolSet, []string, string, error) {
	tools := toolSet{}
	res, err := sess.ListTools(ctx, nil)
	if err != nil {
		return tools, nil, "", fmt.Errorf("criterion 6: tools/list: %w", err)
	}
	for _, t := range res.Tools {
		tools[t.Name] = true
	}

	// Prompts are listed as they come: the catalogue's order is the incident's order, so
	// the report shows the names a client reads rather than a sorted copy.
	pl, err := sess.ListPrompts(ctx, nil)
	if err != nil {
		return tools, nil, "", fmt.Errorf("criterion 6: prompts/list: %w", err)
	}
	var names []string
	for _, p := range pl.Prompts {
		names = append(names, p.Name)
	}

	open, err := sess.GetPrompt(ctx, &sdk.GetPromptParams{Name: "incident.open"})
	if err != nil {
		return tools, names, "", fmt.Errorf("criterion 6: prompts/get incident.open: %w", err)
	}
	var b strings.Builder
	for _, m := range open.Messages {
		if tc, ok := m.Content.(*sdk.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return tools, names, b.String(), nil
}

// mcpCall is one tools/call and returns the text content exactly as a client receives it:
// the JSON payload the server marshalled, before this process decoded anything.
func mcpCall(ctx context.Context, sess *sdk.ClientSession, name string, args map[string]any) (string, error) {
	res, err := sess.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return "", fmt.Errorf("MCP %s: %w", name, err)
	}
	if len(res.Content) == 0 {
		return "", fmt.Errorf("MCP %s: no content", name)
	}
	tc, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		return "", fmt.Errorf("MCP %s: content is %T, want text", name, res.Content[0])
	}
	if res.IsError {
		return tc.Text, fmt.Errorf("MCP %s refused: %s", name, truncate(tc.Text, 300))
	}
	return tc.Text, nil
}

// ttlInPrompt reads the ttl the open prompt states, so the drill asserts the shipped
// default by parsing it rather than by matching a formatting.
var ttlInPrompt = regexp.MustCompile(`ttl="([^"]+)"`)

func shippedTTL(prompt string) (time.Duration, error) {
	m := ttlInPrompt.FindStringSubmatch(prompt)
	if m == nil {
		return 0, fmt.Errorf("incident.open states no ttl")
	}
	return time.ParseDuration(m[1])
}
