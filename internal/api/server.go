// Package api is the REST face: it decodes requests, calls app.Services once, and encodes
// the result. It contains no business rules, no SQL and no policy evaluation — every
// question is answered by the service layer, and every error is an *app.Error mapped to
// RFC 9457 problem+json without reinterpretation (ADR-0003, D68(a)).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/toolinfo"
)

// Server is one REST listener over the shared service layer.
type Server struct {
	Services *app.Services
	Log      *slog.Logger
	// MaxBody bounds a request body. Zero means 1 MiB.
	MaxBody int64
	// Now is the clock used for request timestamps in logs.
	Now func() time.Time
	// MCPTools is the MCP catalogue the capability manifest reports. The composition root
	// wires it to mcp.ToolInfos so the two faces cannot describe different tool sets.
	MCPTools func() []toolinfo.Tool

	mux   *http.ServeMux
	table []route
}

// New builds the router. The route table is the single source of truth for handlers,
// authorization scopes and the OpenAPI contract test.
func New(s *app.Services, log *slog.Logger, mcpTools func() []toolinfo.Tool) *Server {
	if log == nil {
		log = slog.Default()
	}
	srv := &Server{Services: s, Log: log, MaxBody: 1 << 20, Now: time.Now, MCPTools: mcpTools}
	srv.table = routes(srv)
	srv.mux = http.NewServeMux()
	for _, rt := range srv.table {
		rt := rt
		srv.mux.Handle(rt.Method+" "+rt.Pattern, srv.wrap(rt))
	}
	return srv
}

// Handler returns the fully wrapped handler, ready for http.Server.
func (s *Server) Handler() http.Handler { return s }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The id is assigned before routing so a 404 for an undeclared path still carries one:
	// a caller reporting a wrong URL is exactly the caller who needs a correlation id.
	rid := r.Header.Get("X-Request-Id")
	if !validRequestID(rid) {
		rid = newRequestID()
	}
	w.Header().Set("X-Request-Id", rid)
	r = r.WithContext(context.WithValue(r.Context(), requestIDKey, rid))

	match := s.match(r.URL.Path)
	if match == nil {
		writeProblem(w, r, &app.Error{Code: app.CodeNotFound, Field: "route",
			Detail: r.Method + " " + r.URL.Path + " is not a declared route",
			Hint:   "GET /api/v1/capabilities lists every declared route and the scope it requires"})
		return
	}
	if !match.allows(r.Method) {
		w.Header().Set("Allow", strings.Join(match.methods(), ", "))
		writeProblem(w, r, &app.Error{Code: "method_not_allowed",
			Detail: fmt.Sprintf("%s is not declared for %s", r.Method, r.URL.Path),
			Hint:   "use one of the methods in the Allow header"})
		return
	}
	s.mux.ServeHTTP(w, r)
}

// wrap applies the middleware chain around one route. Order matters: a request gets an id
// and route facts before anything can fail, and a credential is verified before a handler
// sees the request.
func (s *Server) wrap(rt route) http.Handler {
	var h http.Handler = rt.Handler
	h = s.withBody(h)
	h = s.withIdempotency(rt, h)
	h = s.withPrincipal(rt, h)
	h = s.withCall(rt, h)
	h = s.withRequestID(h)
	return h
}

type ctxKey int

const (
	requestIDKey ctxKey = iota
)

// withRequestID gives every request an id, reusing a well-formed inbound one so a proxy's
// correlation survives.
func (s *Server) withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-Id")
		if !validRequestID(id) {
			id = newRequestID()
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey, id)))
	})
}

func requestID(r *http.Request) string {
	id, _ := r.Context().Value(requestIDKey).(string)
	return id
}

// withCall records the route facts an audit entry needs: which route and method the call
// arrived on. It is set before authorization so a denial names them.
func (s *Server) withCall(rt route, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := app.WithCall(r.Context(), app.CallInfo{Route: rt.Method + " " + rt.Pattern, Method: rt.Method})
		ctx = app.WithTransport(ctx, "rest")
		if ip, ok := parseRemote(r.RemoteAddr); ok {
			ctx = app.WithRemoteIP(ctx, ip)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// withPrincipal resolves the bearer credential. Health probes and the bootstrap issue route
// are the only paths that reach a handler without one; every other route fails 401 here,
// before a shared service method is called.
func (s *Server) withPrincipal(rt route, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.Public {
			// A public route stays available when an unusable credential is attached: a
			// stale token must not make discovery or a liveness probe fail.
			if cred := bearer(r); cred != "" {
				if p, err := s.Services.Auth.Authenticate(r.Context(), cred); err == nil {
					r = r.WithContext(app.WithPrincipal(r.Context(), p))
				}
			}
			next.ServeHTTP(w, r)
			return
		}
		cred := bearer(r)
		if cred == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="aegis"`)
			writeProblem(w, r, app.Unauthenticated("this route requires a bearer credential"))
			return
		}
		p, err := s.Services.Auth.Authenticate(r.Context(), cred)
		if err != nil {
			var ae *app.Error
			if errors.As(err, &ae) && ae.Code == app.CodeUnauthenticated {
				w.Header().Set("WWW-Authenticate", `Bearer realm="aegis", error="invalid_token"`)
			}
			writeProblem(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(app.WithPrincipal(r.Context(), p)))
	})
}

// withBody caps the request body so a hostile client cannot make the service allocate
// unbounded memory before a handler runs.
func (s *Server) withBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		max := s.MaxBody
		if max <= 0 {
			max = 1 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, max)
		next.ServeHTTP(w, r)
	})
}

// decode reads exactly one JSON value and rejects unknown fields: a typo in an agent's body
// must be an error, not a silently ignored field that makes the call mean something else.
// The returned error names the field when the decoder can identify one.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return app.Invalid("body", "a JSON body is required")
		}
		var ute *json.UnmarshalTypeError
		if errors.As(err, &ute) && ute.Field != "" {
			return app.Invalid(ute.Field, "must be "+ute.Type.String())
		}
		const unknown = "json: unknown field "
		if strings.HasPrefix(err.Error(), unknown) {
			field := strings.Trim(strings.TrimPrefix(err.Error(), unknown), `"`)
			return app.Invalid(field, "unknown field; it is not part of this request shape")
		}
		return app.Invalid("body", "malformed JSON body: "+err.Error())
	}
	if dec.More() {
		return app.Invalid("body", "the body must contain exactly one JSON object")
	}
	return nil
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}
