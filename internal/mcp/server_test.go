package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/api"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/audit"
	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// connectStdio pairs an in-memory transport with the server and returns a live client
// session. The transport is the same newline-delimited JSON the stdio mode speaks; only the
// pipe underneath differs, so what these tests exercise is what a stdio client gets.
func connectStdio(t *testing.T, s *Server, opts *sdk.ClientOptions) *sdk.ClientSession {
	t.Helper()
	if opts == nil {
		opts = &sdk.ClientOptions{}
	}
	st, ct := sdk.NewInMemoryTransports()
	ctx := context.Background()
	go func() { _ = s.Run(ctx, st) }()

	client := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "0"}, opts)
	sess, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func toolNames(t *testing.T, sess *sdk.ClientSession) map[string]bool {
	t.Helper()
	res, err := sess.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	out := map[string]bool{}
	for _, tl := range res.Tools {
		out[tl.Name] = true
	}
	return out
}

func call(t *testing.T, sess *sdk.ClientSession, name string, args any) *sdk.CallToolResult {
	t.Helper()
	res, err := sess.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	return res
}

// body decodes a tool result's text content.
func body(t *testing.T, res *sdk.CallToolResult) map[string]any {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatal("result has no content")
	}
	text, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("content is %T, want text", res.Content[0])
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text.Text), &out); err != nil {
		t.Fatalf("content is not JSON: %v (%s)", err, text.Text)
	}
	return out
}

// TestStdioBootstrapThenDrive is the happy path an agent actually walks: no credential,
// bootstrap one, then use it. It also pins the anonymous catalogue: a client with no token
// is offered only the tools that need no scope.
func TestStdioBootstrapThenDrive(t *testing.T) {
	f := newFixture(t)
	sess := connectStdio(t, f.server, &sdk.ClientOptions{Capabilities: &sdk.ClientCapabilities{}})

	anon := toolNames(t, sess)
	if anon["feeds.create"] || anon["audit.list"] {
		t.Fatalf("an anonymous client was offered scoped tools: %v", anon)
	}
	if !anon["auth.issue_token"] || !anon["health.healthz"] {
		t.Fatalf("an anonymous client cannot bootstrap: %v", anon)
	}

	// The fixture already bootstrapped over the service API, so issuing from an anonymous
	// session is now the "a credential is required" case, not a second bootstrap.
	res := call(t, sess, "auth.issue_token", map[string]any{"agent_id": "third"})
	if !res.IsError {
		t.Fatal("a second bootstrap was allowed")
	}
	if got := body(t, res)["error"].(map[string]any)["code"]; got != app.CodeUnauthenticated {
		t.Fatalf("code = %v, want unauthenticated", got)
	}

	// With the admin token as the stdio credential, the same call works.
	admin := newFixture(t)
	admin.server.opts.StdioToken = admin.tokens["admin"]
	adminSess := connectStdio(t, admin.server, nil)
	all := toolNames(t, adminSess)
	if !all["policies.create"] || !all["events.list"] {
		t.Fatalf("an admin client was not offered the full catalogue: %v", all)
	}

	created := body(t, call(t, adminSess, "auth.issue_token", map[string]any{
		"agent_id": "agent-7", "scopes": []string{"read"}, "ttl": "1h",
		"description": "driven over stdio",
	}))
	secret, _ := created["secret"].(string)
	if secret == "" {
		t.Fatalf("issue_token returned no secret: %v", created)
	}

	// A read token now sees the read catalogue and is refused a mutation with a structured
	// error, not a silent no-op.
	admin.server.opts.StdioToken = secret
	readSess := connectStdio(t, admin.server, nil)
	names := toolNames(t, readSess)
	if !names["feeds.list"] || names["feeds.create"] {
		t.Fatalf("read catalogue is wrong: %v", names)
	}
	refused := call(t, readSess, "feeds.create", map[string]any{
		"name": "x", "url": "https://example.test/hosts", "dialect": "hosts",
		"category": "ads", "refresh_every": "6h", "license": "CC0", "ack_by": "tester",
	})
	if !refused.IsError {
		t.Fatal("a read token created a feed")
	}
	errBody := body(t, refused)["error"].(map[string]any)
	if errBody["code"] != app.CodeForbidden {
		t.Fatalf("code = %v, want forbidden", errBody["code"])
	}
	if errBody["need"] != "admin" {
		t.Fatalf("need = %v, want admin", errBody["need"])
	}
	if errBody["status"] != float64(http.StatusForbidden) {
		t.Fatalf("status = %v, want 403", errBody["status"])
	}
	if errBody["tool"] != "feeds.create" {
		t.Fatalf("tool = %v", errBody["tool"])
	}

	// The refusal is in the chain, and it names the tool and the credential behind the call:
	// the entry is the one an auditor reads to answer "who tried what", so the tool name and
	// the token are the two fields the assertion holds.
	page, err := admin.svcs.Audit.ListAudit(admin.ctx(t, "admin"), audit.Filter{Outcome: audit.OutcomeDenied, Limit: 50})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	found := false
	for _, e := range page.Entries {
		if strings.HasPrefix(e.Transport, "mcp") && e.Route == "mcp/tools/call feeds.create" &&
			e.Outcome == audit.OutcomeDenied && e.ActorID == "agent-7" && e.TokenID != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("refused MCP call left no denial in the chain naming the tool and the token: %+v", page.Entries)
	}
}

// TestUnknownArgumentIsRejected keeps the argument contract strict: a misspelled field is an
// error the caller can fix, not a default that changes what the call means.
func TestUnknownArgumentIsRejected(t *testing.T) {
	f := newFixture(t)
	f.server.opts.StdioToken = f.tokens["admin"]
	sess := connectStdio(t, f.server, nil)
	res := call(t, sess, "feeds.list", map[string]any{"limmits": 5})
	if !res.IsError {
		t.Fatal("a misspelled argument was accepted")
	}
	if got := body(t, res)["error"].(map[string]any)["code"]; got != app.CodeInvalidArgument {
		t.Fatalf("code = %v, want invalid_argument", got)
	}
}

// TestEventSubscriptionDeliversFeedStale is D70 on the MCP face, end to end: an event
// published to the bus wakes a subscribed client, and the event it reads carries the
// emitter's own payload.
//
// The notification names the subscribed URI, not the event: a resource-updated notification
// reaches only sessions whose listen stream names that exact URI, so a subscriber to
// `aegis://events` is woken for the collection and reads the event from it. Both halves are
// asserted — the wake-up, and the payload read back through the resource — because a wake-up
// that finds nothing is not delivery.
func TestEventSubscriptionDeliversFeedStale(t *testing.T) {
	f := newFixture(t)
	f.server.opts.StdioToken = f.tokens["read"]

	updates := make(chan string, 8)
	sess := connectStdio(t, f.server, &sdk.ClientOptions{
		ResourceUpdatedHandler: func(_ context.Context, req *sdk.ResourceUpdatedNotificationRequest) {
			select {
			case updates <- req.Params.URI:
			default:
			}
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := sess.Subscribe(ctx, &sdk.SubscribeParams{URI: ResourceEvents}); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	// The payload is exactly what the emitter produced, rendered by feedbridge.
	payload := map[string]any{
		"feed_id": 4, "feed_name": "phish", "class": "phishing", "state": "warning",
		"last_sync": "2026-12-07T00:00:00Z", "threshold": "2h0m0s", "interval": 2,
	}
	// Subscribe is non-blocking on the client: the listen stream registers with the server
	// on its own goroutine, so publish until the subscription is provably live. Each attempt
	// is a real event with its own sequence, and Publish delivers to live subscribers before
	// it returns, so the event named by the wake-up is the last one published here.
	var published events.Event
	deadline := time.After(15 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
wait:
	for {
		select {
		case <-tick.C:
			ev, err := f.bus.Publish(events.TypeFeedStale, payload)
			if err != nil {
				t.Fatalf("publish: %v", err)
			}
			published = ev
		case uri := <-updates:
			if uri != ResourceEvents {
				t.Errorf("woke for %q, want the subscribed URI %q", uri, ResourceEvents)
			}
			break wait
		case <-deadline:
			t.Fatalf("no resource update after %d published events", published.Sequence)
		}
	}

	// The wake-up says "something happened"; the read says what.
	read, err := sess.ReadResource(ctx, &sdk.ReadResourceParams{URI: ResourceEvents})
	if err != nil {
		t.Fatalf("read %s: %v", ResourceEvents, err)
	}
	var page struct {
		Events []struct {
			Sequence uint64         `json:"sequence"`
			Type     string         `json:"type"`
			Payload  map[string]any `json:"payload"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(read.Contents[0].Text), &page); err != nil {
		t.Fatalf("collection content: %v", err)
	}
	var got bool
	for _, ev := range page.Events {
		if ev.Sequence != published.Sequence {
			continue
		}
		got = true
		if ev.Type != events.TypeFeedStale {
			t.Fatalf("type = %q, want %q", ev.Type, events.TypeFeedStale)
		}
		// Compare through JSON on both sides: the published map holds Go ints and the read
		// payload holds float64, and the claim is about the values, not their Go types.
		want := jsonValue(t, payload)
		if !reflect.DeepEqual(ev.Payload, want) {
			t.Errorf("payload = %v, want %v", ev.Payload, want)
		}
	}
	if !got {
		t.Fatalf("the collection read does not hold sequence %d", published.Sequence)
	}

	// The concrete URI is readable too: a client that wants exactly that event asks for it.
	one, err := sess.ReadResource(ctx, &sdk.ReadResourceParams{URI: EventsURI(published.Sequence)})
	if err != nil {
		t.Fatalf("read %s: %v", EventsURI(published.Sequence), err)
	}
	var single struct {
		Sequence uint64 `json:"sequence"`
	}
	if err := json.Unmarshal([]byte(one.Contents[0].Text), &single); err != nil {
		t.Fatalf("event content: %v", err)
	}
	if single.Sequence != published.Sequence {
		t.Fatalf("aegis://events/%d read back sequence %d", published.Sequence, single.Sequence)
	}

	// And the poll tool agrees with the resource: one bus, two transports, one answer.
	page2 := body(t, call(t, sess, "events.list", map[string]any{"since": published.Sequence - 1}))
	list := page2["events"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["sequence"] != float64(published.Sequence) {
		t.Fatalf("events.list = %v", page2)
	}
}

// TestEventSubscriptionIsScopeGated: a session with no read scope cannot subscribe, and the
// refusal is a protocol error carrying the same structured body a tool error would.
func TestEventSubscriptionIsScopeGated(t *testing.T) {
	f := newFixture(t)
	// No StdioToken: an anonymous session, which carries no scopes.
	sess := connectStdio(t, f.server, nil)
	_, err := sess.ReadResource(context.Background(), &sdk.ReadResourceParams{URI: ResourceEvents})
	if err == nil {
		t.Fatal("an anonymous session read the event resource")
	}
	if !strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("error = %v, want it to name the app code", err)
	}
}

// TestStreamableHTTPCarriesTheSameTools is the transport half of the contract: the same
// catalogue over HTTP, authenticated by a bearer header rather than a process credential.
func TestStreamableHTTPCarriesTheSameTools(t *testing.T) {
	f := newFixture(t)
	f.server.opts.StdioToken = "" // HTTP sessions must authenticate, not inherit a token
	ts := httptest.NewServer(f.server.HTTPHandler())
	// Registered before any session is connected, so it runs last: httptest.Server.Close
	// waits for its open connections, and the client sessions hold a listening stream each.
	// A `defer` here runs before the sessions' own Cleanup and hangs the test.
	t.Cleanup(ts.Close)

	adminClient := &http.Client{Transport: &bearerTransport{token: f.tokens["admin"]}}
	sess := connectHTTP(t, ts.URL, adminClient)
	names := toolNames(t, sess)
	if !names["feeds.create"] || !names["audit.list"] {
		t.Fatalf("HTTP catalogue is missing tools: %v", names)
	}
	status := body(t, call(t, sess, "rules.publish_status", nil))
	if _, ok := status["generation"]; !ok {
		t.Fatalf("rules.publish_status = %v", status)
	}

	// No header at all is refused at the transport, before a session exists: an agent that
	// cannot authenticate is told to get a credential, not handed an empty tool list to
	// interpret (criterion 2).
	anon := sdk.NewClient(&sdk.Implementation{Name: "anon", Version: "0"}, nil)
	tr := &sdk.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: &http.Client{}}
	if sess, err := anon.Connect(context.Background(), tr, nil); err == nil {
		_ = sess.Close()
		t.Fatal("an unauthenticated HTTP client opened a session")
	} else if !strings.Contains(err.Error(), "Unauthorized") && !strings.Contains(err.Error(), "401") {
		t.Fatalf("unauthenticated connect error = %v, want it to name 401", err)
	}
}

// TestToolListsAreIdenticalAcrossTransports is M4 criterion 1: the two transports are two
// ways to the same registry, so a client that switches transports must not have to relearn the
// surface. The comparison is on the serialised list, not on a set of names: a tool that
// changed shape between transports is the failure this catches.
func TestToolListsAreIdenticalAcrossTransports(t *testing.T) {
	f := newFixture(t)

	// Stdio acts as the admin credential; HTTP authenticates with the same one over a header.
	f.server.opts.StdioToken = f.tokens["admin"]
	stdioSess := connectStdio(t, f.server, nil)

	ts := httptest.NewServer(f.server.HTTPHandler())
	t.Cleanup(ts.Close)
	httpSess := connectHTTP(t, ts.URL, &http.Client{Transport: &bearerTransport{token: f.tokens["admin"]}})

	ctx := context.Background()
	a, err := stdioSess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("stdio list: %v", err)
	}
	b, err := httpSess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("http list: %v", err)
	}
	if len(a.Tools) == 0 || len(a.Tools) != len(f.server.Tools()) {
		t.Fatalf("stdio listed %d tools, catalogue holds %d", len(a.Tools), len(f.server.Tools()))
	}
	aj, err := json.Marshal(a.Tools)
	if err != nil {
		t.Fatalf("marshal stdio: %v", err)
	}
	bj, err := json.Marshal(b.Tools)
	if err != nil {
		t.Fatalf("marshal http: %v", err)
	}
	if string(aj) != string(bj) {
		t.Fatalf("tool lists differ between transports:\nstdio: %s\nhttp:  %s", aj, bj)
	}
}

// TestMCPCreateIsVisibleOverREST is M4 criterion 4: a policy created over MCP is the same
// policy the REST face returns at the same id, and its audit entry names the MCP face it came
// from (mcp-http, not a generic "mcp"), so an agent's action is distinguishable in the chain.
func TestMCPCreateIsVisibleOverREST(t *testing.T) {
	f := newFixture(t)
	f.server.opts.StdioToken = "" // the MCP session must authenticate over its header

	// The REST face over the same app.Services, which is the whole point: two transports, one
	// service layer, so agreement is a property rather than a coincidence.
	rest := httptest.NewServer(api.New(f.svcs, slog.New(slog.NewTextHandler(io.Discard, nil)), ToolInfos))
	t.Cleanup(rest.Close)

	mcpTS := httptest.NewServer(f.server.HTTPHandler())
	t.Cleanup(mcpTS.Close)
	sess := connectHTTP(t, mcpTS.URL, &http.Client{Transport: &bearerTransport{token: f.tokens["admin"]}})

	created := body(t, call(t, sess, "policies.create", map[string]any{
		"name": "round-trip", "mode": "enforce", "priority": 5,
		"rules": []map[string]any{{"pattern": "rt.example.test", "match": "exact", "action": "nxdomain"}},
	}))
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("policies.create returned no id: %v", created)
	}

	req, err := http.NewRequest(http.MethodGet, rest.URL+"/api/v1/policies/"+id, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+f.tokens["admin"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("REST read: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("REST read status = %d, want 200", resp.StatusCode)
	}
	var overREST struct {
		ID   string `json:"id"`
		Spec struct {
			Name string `json:"name"`
		} `json:"spec"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&overREST); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if overREST.ID != id || overREST.Spec.Name != "round-trip" {
		t.Fatalf("REST answered %+v, want the policy MCP created (%s, name round-trip)", overREST, id)
	}

	// The audit entry names the transport, the tool and the object.
	page, err := f.svcs.Audit.ListAudit(f.ctx(t, "admin"), audit.Filter{Limit: 50})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	found := false
	for _, e := range page.Entries {
		if e.Transport == "mcp-http" && e.Route == "mcp/tools/call policies.create" && e.ObjectID == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit entry for the MCP HTTP create: %+v", page.Entries)
	}
}

// jsonValue normalises a Go value into what a JSON round trip yields, so a comparison about
// the wire shape is not defeated by int versus float64.
func jsonValue(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// connectHTTP pairs the Streamable HTTP transport with a live client session.
func connectHTTP(t *testing.T, url string, client *http.Client) *sdk.ClientSession {
	t.Helper()
	tr := &sdk.StreamableClientTransport{Endpoint: url, HTTPClient: client}
	c := sdk.NewClient(&sdk.Implementation{Name: "http-test", Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	sess, err := c.Connect(ctx, tr, nil)
	if err != nil {
		t.Fatalf("connect http: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

// bearerTransport adds the Authorization header to every request the MCP client makes.
type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b *bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	base := b.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(r)
}

// TestProtocolErrorCarriesTheAppCode pins the resource-read refusal body, which a client
// parses to decide whether to re-authenticate or stop.
func TestErrorBodiesAreConsistent(t *testing.T) {
	cases := []struct {
		err    error
		code   string
		status int
	}{
		{app.Invalid("name", "bad"), app.CodeInvalidArgument, 422},
		{app.Unauthenticated("no"), app.CodeUnauthenticated, 401},
		{app.Forbidden("admin"), app.CodeForbidden, 403},
		{app.NotFound("feed", "9"), app.CodeNotFound, 404},
		{app.Conflict("no"), app.CodeConflict, 409},
		{app.Busy("no"), app.CodeBusy, 503},
		{app.Unavailable("no"), app.CodeUnavailable, 503},
		{app.Upstream("no"), app.CodeUpstream, 502},
		{app.Internal("no"), app.CodeInternal, 500},
		{errors.New("plain"), app.CodeInternal, 500},
	}
	for _, c := range cases {
		res := resultForError("x.y", c.err)
		if !res.IsError {
			t.Errorf("%v: not marked as an error", c.err)
			continue
		}
		text := res.Content[0].(*sdk.TextContent).Text
		var got struct {
			Error errorBody `json:"error"`
		}
		if err := json.Unmarshal([]byte(text), &got); err != nil {
			t.Fatalf("%v: %v", c.err, err)
		}
		if got.Error.Code != c.code || got.Error.Status != c.status {
			t.Errorf("%v: code/status = %s/%d, want %s/%d", c.err, got.Error.Code, got.Error.Status, c.code, c.status)
		}
		if c.code == app.CodeForbidden && got.Error.Need != "admin" {
			t.Errorf("forbidden body lost the required scope: %+v", got.Error)
		}
	}
}
