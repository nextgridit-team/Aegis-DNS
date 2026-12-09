package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/toolinfo"
)

// Version is the server implementation version reported at initialize. It is set from the
// build when the daemon has one.
const Version = "0.4.0"

// Options configure a server.
type Options struct {
	// Version is the implementation version clients see. Empty means Version.
	Version string
	// Log receives transport and delivery diagnostics. Never the MCP wire itself: stdout
	// belongs to the protocol in stdio mode.
	Log *slog.Logger
	// StdioToken is the credential a stdio session acts as, resolved from the environment
	// or a file by the caller. It is the only way a stdio session is authenticated: there
	// is no per-request header on a pipe.
	StdioToken string
}

// Server is one MCP face over the shared service layer.
type Server struct {
	services *app.Services
	opts     Options
	log      *slog.Logger

	sdk    *sdk.Server
	tools  []*tool
	byName map[string]*tool

	mu   sync.Mutex
	subs map[string]context.CancelFunc
}

// New builds the server and registers every tool in Catalog(). A tool whose Schema or Call
// is missing is a programming error and panics here rather than at the first call.
func New(s *app.Services, opts Options) *Server {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.Version == "" {
		opts.Version = Version
	}
	srv := &Server{
		services: s, opts: opts, log: opts.Log,
		tools:  Catalog(),
		byName: map[string]*tool{},
		subs:   map[string]context.CancelFunc{},
	}
	for _, t := range srv.tools {
		if t.Schema == nil || t.Call == nil {
			panic("mcp: tool " + t.Name + " is missing a schema or a handler")
		}
		if _, dup := srv.byName[t.Name]; dup {
			panic("mcp: duplicate tool " + t.Name)
		}
		srv.byName[t.Name] = t
	}
	srv.sdk = sdk.NewServer(&sdk.Implementation{
		Name: "aegis-dns", Title: "Aegis DNS", Version: opts.Version,
		Description: "Threat-intelligence feeds, policy authoring and DNS resolution control. Every tool is one operation of the same service layer the REST API uses.",
	}, &sdk.ServerOptions{
		Logger:             opts.Log,
		Instructions:       Instructions,
		SubscribeHandler:   srv.handleSubscribe,
		UnsubscribeHandler: srv.handleUnsubscribe,
	})
	for _, t := range srv.tools {
		srv.sdk.AddTool(&sdk.Tool{
			Name: t.Name, Title: t.Title, Description: t.Description,
			InputSchema: t.Schema,
			Annotations: &sdk.ToolAnnotations{
				ReadOnlyHint:    !t.Mutating,
				DestructiveHint: boolPtr(t.Name == "feeds.delete" || t.Name == "policies.delete"),
				IdempotentHint:  !t.Mutating,
				// sync reaches a third-party source; everything else is local.
				OpenWorldHint: boolPtr(t.Name == "feeds.sync" || t.Name == "feeds.sync_all"),
			},
		}, srv.call(t))
	}
	srv.registerResources()
	srv.registerPrompts()
	srv.sdk.AddReceivingMiddleware(srv.filterTools)
	return srv
}

// Instructions is the server-level guidance a client shows its model. It states the rules
// the platform actually enforces, in the order an agent needs them.
const Instructions = `Aegis DNS control plane. You are talking to a live DNS filtering platform.
Work in this order: health.readyz (is the process able), auth.issue_token (only if you hold no
credential and the token table is empty), feeds.list -> feeds.create -> feeds.sync ->
rules.publish, then queries.list to confirm what was blocked and audit.verify before quoting
the log.
Tools are the platform's own operations: nothing here is a convenience wrapper that decides
anything itself. A refused call comes back as isError with {"error":{"code":...}}: read the
code, do not retry it unchanged. Codes are invalid_argument, unauthenticated, forbidden (with
"need"), not_found, conflict, busy (retryable), unavailable, upstream_failed, internal.
feed.stale events: read them with events.list or subscribe to the aegis://events resource.
Each event's payload is the emitter's own verdict (feed id, name, class, state, last sync,
threshold, interval); stale is computed from Aegis's last successful sync, never from
publisher-supplied fields.`

// SDK returns the underlying protocol server: tests and the daemon's HTTP handler need it.
func (s *Server) SDK() *sdk.Server { return s.sdk }

// Tools returns the catalogue, for the contract test and for `aegisctl mcp tools`.
func (s *Server) Tools() []*tool { return s.tools }

// ToolInfos is the manifest view of the same catalogue: one entry per registered tool, in
// registration order. The REST capability endpoint embeds this rather than maintaining a
// second list, so a tool added here cannot be missing from the manifest.
func ToolInfos() []toolinfo.Tool {
	catalog := Catalog()
	out := make([]toolinfo.Tool, 0, len(catalog))
	for _, t := range catalog {
		out = append(out, toolinfo.Tool{
			Name:        t.Name,
			Scope:       string(t.Scope),
			Destructive: t.Name == "feeds.delete" || t.Name == "policies.delete",
			Description: t.Description,
		})
	}
	return out
}

// RunStdio serves the protocol on stdin/stdout until the peer closes it. Stdout is the
// protocol's: the caller must have routed logs to stderr before calling this.
func (s *Server) Run(ctx context.Context, transport sdk.Transport) error {
	return s.sdk.Run(ctx, transport)
}

// HTTPHandler is the Streamable HTTP face. It is mounted by aegisd on its own listener, so
// an agent that cannot spawn a process still drives the platform with a bearer token.
//
// Every request must carry a usable credential before the protocol sees it. That is M4
// criterion 2's first half — HTTP without a token is a 401, not a session that lists no tools
// — and it is deliberately transport-level: a token is checked once per request here, and the
// service layer checks it again per call, so an offer and a grant can never disagree.
func (s *Server) HTTPHandler() http.Handler {
	h := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return s.sdk },
		&sdk.StreamableHTTPOptions{
			Logger:         s.log,
			SessionTimeout: 30 * time.Minute,
			// The listener is where the daemon was told to listen; DNS-rebinding
			// protection is the daemon's concern, and it is enabled by default here.
		})
	return s.requireBearer(s.observePeer(h))
}

// observePeer records the address the HTTP listener actually saw. The SDK does not expose a
// peer address on RequestExtra, so the transport layer is the only place it can be captured:
// without this, an audit row for an HTTP session has no address the process observed, and the
// only remaining default would be one this process invented. A request whose RemoteAddr cannot
// be parsed leaves the context without an address; the audit entry then omits the field rather
// than claiming a peer.
func (s *Server) observePeer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip, err := parsePeer(r.RemoteAddr); err == nil {
			r = r.WithContext(app.WithRemoteIP(r.Context(), ip))
		}
		next.ServeHTTP(w, r)
	})
}

// requireBearer refuses a request with no credential, or one the platform does not recognise,
// with a problem+json body in the same vocabulary the REST face uses.
func (s *Server) requireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred := bearerOf(r.Header)
		if cred == "" {
			writeAuthFailure(w, app.Unauthenticated("the MCP endpoint requires an Authorization: Bearer credential"))
			return
		}
		if _, err := s.services.Auth.Authenticate(r.Context(), cred); err != nil {
			writeAuthFailure(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// writeAuthFailure answers the transport handshake. It uses the app error's own code, so a
// revoked token and a missing one are distinguishable to the caller.
func writeAuthFailure(w http.ResponseWriter, err error) {
	code := app.CodeOf(err)
	if code == "" {
		code = app.CodeUnauthenticated
	}
	body := errorBody{Code: code, Detail: err.Error(), Status: statusOf(code)}
	var ae *app.Error
	if errors.As(err, &ae) {
		body.Detail, body.Field, body.Need = ae.Detail, ae.Field, ae.Need
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("WWW-Authenticate", `Bearer realm="aegis-mcp"`)
	w.WriteHeader(body.Status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": body})
}

// call binds one tool to one service method. Everything a transport does happens here and
// nowhere else: resolve the caller, put the call facts in the context, call the service,
// map the answer.
func (s *Server) call(t *tool) sdk.ToolHandler {
	return func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		cctx, _, err := s.identity(ctx, "tools/call "+t.Name, req.Extra)
		if err != nil {
			// A bad credential is the caller's problem and must be an error it can read,
			// not a protocol error it cannot.
			return resultForError(t.Name, err), nil
		}
		out, err := t.Call(cctx, s.services, req.Params.Arguments)
		if err != nil {
			// Authorization is deliberately not pre-checked here. The service method checks
			// the principal and records a denial in the audit chain before returning
			// ErrForbidden, so a refusal is a fact in the log rather than an absence the
			// transport invented. t.Scope gates what the caller is *offered* (filterTools);
			// the service gates what it may *do*.
			return resultForError(t.Name, err), nil
		}
		return resultForOK(t.Name, out)
	}
}

// principal resolves the caller's credential. HTTP sessions send a bearer header; a stdio
// session has none, so the credential the process was started with is the one it acts as.
// No credential at all is not an error here: it is an anonymous principal, and the service
// answers with unauthenticated — except for the bootstrap path, which is exactly the case
// where there is nothing to authenticate with yet.
func (s *Server) principal(ctx context.Context, extra *sdk.RequestExtra) (app.Principal, bool, error) {
	cred := ""
	if extra != nil {
		cred = bearerOf(extra.Header)
	}
	if cred == "" {
		cred = s.opts.StdioToken
	}
	if cred == "" {
		// No principal at all, rather than an anonymous one. The distinction is load
		// bearing: app treats "no principal" as "no credential exists yet", which is the
		// only state in which bootstrap is allowed. Setting an anonymous principal here
		// would turn the one legitimate bootstrap into a 403.
		return app.Principal{}, false, nil
	}
	p, err := s.services.Auth.Authenticate(ctx, cred)
	if err != nil {
		return app.Principal{}, false, err
	}
	return p, true, nil
}

// transportFacts stamps what a call is before anyone is authenticated: which tool, which
// transport, which address. It must come first, because the principal a service resolves
// carries the transport it was resolved on, and that is what the audit entry records.
//
// The name distinguishes the two MCP faces (M4 criterion 4): `mcp-stdio` for a session whose
// credential came from the process, `mcp-http` for one that carried a bearer header. An
// auditor reading the chain can then tell which face an agent used, not just that it was MCP.
func transportFacts(ctx context.Context, transport, route, ip string) context.Context {
	ctx = app.WithTransport(ctx, transport)
	ctx = app.WithCall(ctx, app.CallInfo{Route: "mcp/" + route, Method: "mcp"})
	if addr, err := parsePeer(ip); err == nil {
		ctx = app.WithRemoteIP(ctx, addr)
	}
	return ctx
}

// transportName is the face a request arrived on. A stdio session carries no request headers;
// an HTTP session always does.
func transportName(extra *sdk.RequestExtra) string {
	if extra != nil && extra.Header != nil {
		return "mcp-http"
	}
	return "mcp-stdio"
}

// identity resolves the caller with the transport facts already in place, so the audit
// entry for a call names the MCP face rather than the default.
func (s *Server) identity(ctx context.Context, route string, extra *sdk.RequestExtra) (context.Context, app.Principal, error) {
	transport := transportName(extra)
	cctx := transportFacts(ctx, transport, route, "")
	p, ok, err := s.principal(cctx, extra)
	if err != nil {
		return cctx, p, err
	}
	if !ok {
		return cctx, app.Principal{AgentID: "anonymous", Transport: transport}, nil
	}
	return app.WithPrincipal(cctx, p), p, nil
}

// toolContext is identity with a principal already in hand: the shape a unit test uses when
// it exercises a tool without a transport in the way.
func toolContext(ctx context.Context, t *tool, p app.Principal, ip string) context.Context {
	return app.WithPrincipal(transportFacts(ctx, "mcp-stdio", "tools/call "+t.Name, ip), p)
}

// filterTools makes the catalogue match the credential. A client is offered exactly the
// tools its token can use, so an agent does not plan around a call that will be refused.
// The filter is an offer, not a grant: every service method checks again.
func (s *Server) filterTools(next sdk.MethodHandler) sdk.MethodHandler {
	return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
		res, err := next(ctx, method, req)
		if err != nil || method != "tools/list" {
			return res, err
		}
		list, ok := res.(*sdk.ListToolsResult)
		if !ok {
			return res, nil
		}
		p, ok, perr := s.principal(ctx, req.GetExtra())
		if perr != nil {
			// An unusable credential sees no tools at all. The call that follows will say
			// why in its own words.
			return &sdk.ListToolsResult{Tools: nil}, nil
		}
		kept := make([]*sdk.Tool, 0, len(list.Tools))
		for _, st := range list.Tools {
			t, found := s.byName[st.Name]
			if !found {
				continue
			}
			// A caller with no credential is offered only the tools that declare no scope:
			// the bootstrap issue and the health reads.
			if t.Scope == "" || (ok && (p.HasScope(t.Scope) || (t.AlternateScope != "" && p.HasScope(t.AlternateScope)))) {
				kept = append(kept, st)
			}
		}
		list.Tools = kept
		return list, nil
	}
}

// --- results ---------------------------------------------------------------------------

// errorBody is the structured body of a refused or failed tool call. It repeats the service
// error's own vocabulary rather than inventing a second one: code is the *app.Error code,
// status is the HTTP status the REST face gives the same code, and need is the scope that
// was missing.
type errorBody struct {
	Code      string `json:"code"`
	Detail    string `json:"detail,omitempty"`
	Field     string `json:"field,omitempty"`
	Need      string `json:"need,omitempty"`
	Status    int    `json:"status,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Retryable bool   `json:"retryable,omitempty"`
	// Hint is the service error's own remedy, the same sentence the REST problem body carries.
	// It is here because a refusal an agent can act on is the point of the hint: a body with a
	// code and blockers but no remedy sends the agent to documentation to learn the next call.
	Hint string `json:"hint,omitempty"`
	// BlockedBy mirrors the REST problem body: the stored policies a refusal names, with the
	// rules each would restore, so an agent acts on the same structure on either face.
	BlockedBy []app.PolicyBlocker `json:"blocked_by,omitempty"`
}

// jsonrpcCode maps an app error code to the JSON-RPC code a resource read returns in its
// protocol error. Tool errors use isError instead; this exists so the two surfaces agree on
// which class of failure the caller is looking at.
func jsonrpcCode(code string) int64 {
	switch code {
	case app.CodeInvalidArgument:
		return -32602 // Invalid params
	case app.CodeInternal:
		return -32603 // Internal error
	default:
		return -32000 // Server error: a domain refusal
	}
}

// statusOf is the HTTP status the REST face gives the same code (api/problem.go). It is
// repeated here as a value, not shared, because the two faces must be able to stay
// independent; a test asserts they agree.
func statusOf(code string) int {
	switch code {
	case app.CodeInvalidArgument:
		return 422
	case app.CodeUnauthenticated:
		return 401
	case app.CodeForbidden:
		return 403
	case app.CodeNotFound:
		return 404
	case app.CodeConflict, app.CodeRevertBlockedByPolicy:
		return 409
	case app.CodeBusy, app.CodeUnavailable:
		return 503
	case app.CodeUpstream:
		return 502
	default:
		return 500
	}
}

// resultForError renders err as a tool error the client can act on.
func resultForError(toolName string, err error) *sdk.CallToolResult {
	body := errorBody{Code: app.CodeOf(err), Detail: err.Error(), Tool: toolName}
	var ae *app.Error
	if errors.As(err, &ae) {
		body.Detail = ae.Detail
		body.Field = ae.Field
		body.Need = ae.Need
		body.Hint = ae.Hint
		body.BlockedBy = ae.Blockers
	}
	if body.Code == "" {
		body.Code = app.CodeInternal
	}
	body.Status = statusOf(body.Code)
	body.Retryable = body.Code == app.CodeBusy || body.Code == app.CodeUnavailable
	payload, _ := json.Marshal(map[string]any{"error": body})
	return &sdk.CallToolResult{
		IsError:           true,
		Content:           []sdk.Content{&sdk.TextContent{Text: string(payload)}},
		StructuredContent: map[string]any{"error": body},
	}
}

// resultForOK renders a service result. A void operation returns {"ok":true} rather than an
// empty body, so "it worked" is distinguishable from "the server sent nothing".
func resultForOK(toolName string, out any) (*sdk.CallToolResult, error) {
	if out == nil {
		out = map[string]any{"ok": true}
	}
	payload, err := json.Marshal(out)
	if err != nil {
		return resultForError(toolName, app.Internal("the service returned a value that could not be encoded")), nil
	}
	return &sdk.CallToolResult{
		Content:           []sdk.Content{&sdk.TextContent{Text: string(payload)}},
		StructuredContent: json.RawMessage(payload),
	}, nil
}

// --- resources -------------------------------------------------------------------------

// Resource events is the live feed consumers subscribe to.
const ResourceEvents = "aegis://events"

// EventsURI is the concrete URI of one event: aegis://events/<sequence>. A client is
// notified about the concrete URI so it can read exactly the event that fired.
func EventsURI(seq uint64) string { return ResourceEvents + "/" + strconv.FormatUint(seq, 10) }

func (s *Server) registerResources() {
	s.sdk.AddResource(&sdk.Resource{
		URI: ResourceEvents, Name: "events", Title: "Platform events",
		Description: "Retained platform events, newest window. Subscribe to be notified as they are published. feed.stale carries the stale emitter's verdict for one feed.",
		MIMEType:    "application/json",
	}, s.readEventCollection)

	s.sdk.AddResourceTemplate(&sdk.ResourceTemplate{
		URITemplate: ResourceEvents + "/{sequence}", Name: "event", Title: "One platform event",
		Description: "A single event by sequence number, with the producer's payload verbatim.",
		MIMEType:    "application/json",
	}, s.readOneEvent)
}

// readEventCollection renders the retained window. It goes through app.Events.ListEvents so
// the resource and the tool cannot disagree, and so the scope check happens in one place.
func (s *Server) readEventCollection(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
	ctx, _, err := s.identity(ctx, "resources/read "+ResourceEvents, req.Extra)
	if err != nil {
		return nil, protocolError(err)
	}
	page, err := s.services.Events.ListEvents(ctx, app.EventFilter{Limit: 100})
	if err != nil {
		return nil, protocolError(err)
	}
	return jsonResource(ResourceEvents, page)
}

// readOneEvent renders one event from the retained window.
func (s *Server) readOneEvent(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
	uri := req.Params.URI
	raw := strings.TrimPrefix(uri, ResourceEvents+"/")
	seq, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return nil, protocolError(app.Invalid("uri", "a resource uri is aegis://events or aegis://events/<sequence>"))
	}
	ctx, _, perr := s.identity(ctx, "resources/read "+uri, req.Extra)
	if perr != nil {
		return nil, protocolError(perr)
	}
	// Reading one event is a read of the window after the previous sequence, so it is the
	// same service call every other read uses, and an evicted sequence reports truncated
	// instead of pretending the event never existed.
	page, lerr := s.services.Events.ListEvents(ctx, app.EventFilter{Since: seq - 1, Limit: 1})
	if lerr != nil {
		return nil, protocolError(lerr)
	}
	if len(page.Events) == 0 || page.Events[0].Sequence != seq {
		return nil, sdk.ResourceNotFoundError(uri)
	}
	return jsonResource(uri, page.Events[0])
}

func jsonResource(uri string, v any) (*sdk.ReadResourceResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return &sdk.ReadResourceResult{Contents: []*sdk.ResourceContents{
		{URI: uri, MIMEType: "application/json", Text: string(b)},
	}}, nil
}

// protocolError turns a service error into a JSON-RPC error whose data carries the same
// structured body a tool error would, so a client reading a resource and a client calling a
// tool see one vocabulary.
func protocolError(err error) error {
	code := app.CodeOf(err)
	if code == "" {
		code = app.CodeInternal
	}
	body := errorBody{Code: code, Detail: err.Error(), Status: statusOf(code)}
	var ae *app.Error
	if errors.As(err, &ae) {
		body.Detail, body.Field, body.Need = ae.Detail, ae.Field, ae.Need
		body.Hint = ae.Hint
		body.BlockedBy = ae.Blockers
	}
	data, _ := json.Marshal(map[string]any{"error": body})
	return &jsonrpc.Error{Code: jsonrpcCode(code), Message: code + ": " + body.Detail, Data: data}
}

// --- subscriptions ---------------------------------------------------------------------

// handleSubscribe opens a bus subscription for a session and notifies it as events arrive.
// The subscription is the delivery mechanism D70 asks for: the MCP client is not polling.
func (s *Server) handleSubscribe(ctx context.Context, req *sdk.SubscribeRequest) error {
	if req.Params.URI != ResourceEvents && !strings.HasPrefix(req.Params.URI, ResourceEvents+"/") {
		return sdk.ResourceNotFoundError(req.Params.URI)
	}
	cctx, _, err := s.identity(ctx, "resources/subscribe "+req.Params.URI, req.Extra)
	if err != nil {
		return protocolError(err)
	}
	// Authorize through the service (the same read check events.list makes) before opening
	// a stream: a subscription is also a read.
	if _, err := s.services.Events.ListEvents(cctx, app.EventFilter{Limit: 1}); err != nil {
		return protocolError(err)
	}
	sub, err := s.services.Events.Subscribe(cctx)
	if err != nil {
		return protocolError(err)
	}

	id := req.Session.ID() + "|" + req.Params.URI
	subCtx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	if prev, ok := s.subs[id]; ok {
		prev()
	}
	s.subs[id] = cancel
	s.mu.Unlock()

	go s.deliver(subCtx, req, sub)
	s.log.Info("mcp: subscribed", "session", req.Session.ID(), "uri", req.Params.URI)
	return nil
}

// handleUnsubscribe stops the subscription. A session that goes away without unsubscribing
// is cleaned up by the delivery loop when its send fails.
func (s *Server) handleUnsubscribe(_ context.Context, req *sdk.UnsubscribeRequest) error {
	id := req.Session.ID() + "|" + req.Params.URI
	s.mu.Lock()
	cancel, ok := s.subs[id]
	if ok {
		delete(s.subs, id)
	}
	s.mu.Unlock()
	if ok {
		cancel()
	}
	return nil
}

// deliver pushes events to one subscriber. A notification failure ends the loop: the
// session is gone, and continuing would grow a goroutine per dead client.
//
// One notification per event, and it names the URI the client actually subscribed to. The
// SDK delivers a resource-updated notification only to sessions whose listen stream names
// that exact URI, so a notification about the concrete `aegis://events/<sequence>` URI would
// be silently dropped for a session subscribed to `aegis://events` — the "read exactly the
// event that fired" idea has to be the client reading `aegis://events` (or the concrete URI)
// after the wake-up, not a second notification nobody receives.
func (s *Server) deliver(ctx context.Context, req *sdk.SubscribeRequest, sub *events.Subscription) {
	defer sub.Close()
	sess := req.Session
	for {
		select {
		case <-ctx.Done():
			return
		case ev, open := <-sub.C():
			if !open {
				s.log.Warn("mcp: subscription ended", "session", sess.ID(),
					"uri", req.Params.URI, "reason", sub.Reason(), "dropped", sub.Dropped())
				return
			}
			if err := sess.NotifyResourceUpdated(ctx, &sdk.ResourceUpdatedNotificationParams{URI: req.Params.URI}); err != nil {
				return
			}
			s.log.Debug("mcp: event delivered", "session", sess.ID(),
				"uri", req.Params.URI, "sequence", ev.Sequence, "type", ev.Type)
		}
	}
}

// Close drops every live subscription. The daemon calls it on shutdown so no delivery
// goroutine outlives the process's listeners.
func (s *Server) Close() {
	s.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.subs))
	for id, c := range s.subs {
		cancels = append(cancels, c)
		delete(s.subs, id)
	}
	s.mu.Unlock()
	for _, c := range cancels {
		c()
	}
}

// --- small helpers ---------------------------------------------------------------------

func bearerOf(h http.Header) string {
	if h == nil {
		return ""
	}
	v := h.Get("Authorization")
	if len(v) < 7 || !strings.EqualFold(v[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(v[7:])
}

func boolPtr(b bool) *bool { return &b }

// parsePeer turns the address the listener observed into the netip.Addr an audit entry
// records. It takes only what RemoteAddr carried: a forwarded header is a claim by the caller,
// not a peer this process saw, and is never substituted here.
func parsePeer(remoteAddr string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	return netip.ParseAddr(host)
}
