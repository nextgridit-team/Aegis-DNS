package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/ingest"
	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/jsonkeys"
	"github.com/nextgridit-team/aegis-dns/internal/policy"
)

type openAPIDoc struct {
	OpenAPI string `json:"openapi"`
	Info    struct {
		Version string `json:"version"`
	} `json:"info"`
	Paths map[string]map[string]struct {
		OperationID string `json:"operationId"`
		Security    []any  `json:"security"`
		Responses   map[string]struct {
			Description string `json:"description"`
		} `json:"responses"`
	} `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

func loadOpenAPI(t *testing.T) openAPIDoc {
	t.Helper()
	raw, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		t.Fatalf("read docs/openapi.json: %v", err)
	}
	rejectDuplicateKeys(t, "docs/openapi.json", raw)
	var doc openAPIDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("docs/openapi.json is not valid JSON: %v", err)
	}
	return doc
}

// rejectDuplicateKeys fails on a key repeated inside one JSON object.
//
// encoding/json keeps the last value and silently drops the earlier one, so a document with a
// duplicated key parses cleanly in Go, Python and jq alike: every reader that goes through a
// parser sees only half of it. RFC 8259 calls such an object ambiguous and OpenAPI validators
// reject it, so the bytes are checked rather than the decode trusted (jsonkeys.Reject).
//
// It exists because a released document carried two `description` keys on one operation — the
// first was the claim the change was made to delete, and it was the one a person reading the
// file hit first. The gate compared the document with the router through the same last-wins
// parser, so nothing failed.
func rejectDuplicateKeys(t *testing.T, name string, raw []byte) {
	t.Helper()
	if err := duplicateKeyError(name, raw); err != nil {
		t.Fatal(err)
	}
}

// duplicateKeyError is the loaders' check as a value, so a test can observe the refusal instead
// of having to fail in order to see it.
func duplicateKeyError(name string, raw []byte) error {
	if err := jsonkeys.Reject(raw); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// TestTheDocumentLoadersRefuseARepeatedKey: both loaders hand the bytes they were given to the
// duplicate-key check before decoding them, so a document carrying a repeated key is refused
// rather than compared through a decode that keeps the last copy. Proved by removal: with the
// check gone this test passes a document whose second `description` would win.
func TestTheDocumentLoadersRefuseARepeatedKey(t *testing.T) {
	const repeated = `{"paths":{"/x":{"get":{"description":"first","description":"second"}}}}`
	err := duplicateKeyError("a document", []byte(repeated))
	if err == nil {
		t.Fatal("a document with two description keys on one operation was accepted")
	}
	for _, want := range []string{"a document", `"description"`, "appears twice"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err.Error(), want)
		}
	}

	// The same check must pass the documents this tree ships.
	raw, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		t.Fatalf("read docs/openapi.json: %v", err)
	}
	if err := duplicateKeyError("docs/openapi.json", raw); err != nil {
		t.Fatalf("the shipped document is refused: %v", err)
	}

	// And the parity fixture is read through the same rule.
	before, err := readParityAuditVersion("../../docs/public-contract/parity-audit.json")
	if err != nil {
		t.Fatalf("the shipped parity fixture is refused: %v", err)
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "parity-audit.json")
	if err := os.WriteFile(bad, []byte(`{"contract_version":"1.0.0","contract_version":"9.9.9"}`), 0o600); err != nil {
		t.Fatalf("write the duplicate-bearing fixture: %v", err)
	}
	if got, err := readParityAuditVersion(bad); err == nil {
		t.Fatalf("readParityAuditVersion accepted a repeated key and returned %q", got)
	}
	if before == "" {
		t.Fatal("the shipped parity fixture carries no contract_version")
	}
}

// TestOpenAPIDeclaresRouter proves the document and the router are the same surface, in both
// directions, and that every $ref resolves.
func TestOpenAPIDeclaresRouter(t *testing.T) {
	doc := loadOpenAPI(t)
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Fatalf("openapi = %q, want 3.1.x", doc.OpenAPI)
	}
	f := newFixture(t)

	type key struct{ method, path string }
	declared := map[key]bool{}
	ids := map[string]string{}
	var declaredRoutes []openAPIRoute
	for path, ops := range doc.Paths {
		if !strings.HasPrefix(path, "/") {
			t.Fatalf("bad path key %q", path)
		}
		for method, op := range ops {
			m := strings.ToUpper(method)
			if m != "GET" && m != "POST" && m != "PUT" && m != "DELETE" && m != "PATCH" {
				continue
			}
			k := key{m, path}
			if declared[k] {
				t.Fatalf("%s declared twice (%s)", k, op.OperationID)
			}
			if op.OperationID == "" {
				t.Fatalf("%s %s has no operationId", m, path)
			}
			if prev, dup := ids[op.OperationID]; dup {
				t.Fatalf("operationId %q used by %s and %s", op.OperationID, prev, k)
			}
			ids[op.OperationID] = fmt.Sprint(k)
			if len(op.Responses) == 0 {
				t.Fatalf("%s %s declares no responses", m, path)
			}
			for code := range op.Responses {
				if code != "default" && (len(code) != 3 || code[0] < '1' || code[0] > '5') {
					t.Fatalf("%s %s has a non-status response key %q", m, path, code)
				}
			}
			declared[k] = true
			declaredRoutes = append(declaredRoutes, openAPIRoute{Method: m, Path: path})
		}
	}

	var served []routeSpec
	for _, rt := range f.server.Routes() {
		served = append(served, routeSpec{Method: rt.Method, Pattern: rt.Pattern})
	}
	for _, mm := range compareOpenAPIRouteSets(served, declaredRoutes, nil) {
		t.Errorf("%s %s %s: %s", mm.Direction, mm.Method, mm.Path, mm.Reason)
	}

	// Unresolvable $refs are the failure mode of hand-written specs.
	raw, _ := json.Marshal(doc)
	missing := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if k == "$ref" {
					if s, ok := val.(string); ok {
						name := strings.TrimPrefix(s, "#/components/schemas/")
						if _, ok := doc.Components.Schemas[name]; !ok && strings.HasPrefix(s, "#/components/schemas/") {
							missing[name] = true
						}
					}
				}
				walk(val)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	var generic any
	_ = json.Unmarshal(raw, &generic)
	walk(generic)
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for n := range missing {
			names = append(names, n)
		}
		sort.Strings(names)
		t.Fatalf("unresolved schema refs: %s", strings.Join(names, ", "))
	}
}

// TestOpenAPIStatusesAreReal exercises every route and asserts the set of statuses the
// server actually produced equals the set the document promises. A code that is documented
// but unreachable is a lie to clients; a code the server can return but nobody wrote down is
// worse.
func TestOpenAPIStatusesAreReal(t *testing.T) {
	doc := loadOpenAPI(t)
	f := newFixture(t)

	// Readiness before a generation exists is the one documented 503.
	fresh := newFixtureNoPublish(t)
	if code, _, _ := fresh.do(t, "GET", "/readyz", "", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("readyz before publish = %d, want 503", code)
	}

	// The alias must report the same cold-start verdict as /readyz.
	if code, _, _ := fresh.do(t, "GET", "/api/v1/health/ready", "", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("health/ready before publish = %d, want 503", code)
	}

	observed := map[string]map[int]bool{}
	note := func(method, path string, code int) {
		k := method + " " + path
		if observed[k] == nil {
			observed[k] = map[int]bool{}
		}
		observed[k][code] = true
	}

	for _, rt := range f.server.Routes() {
		t.Run(rt.Method+" "+rt.Pattern, func(t *testing.T) {
			// 1. No credential (401 for protected routes, success for public ones).
			fx := f.fixtureFor(t, rt.Pattern, rt.Method)
			code, _, _ := f.do(t, rt.Method, fx.path, "", fx.body)
			note(rt.Method, rt.Pattern, code)

			// 2. A read credential: read routes succeed, everything else is refused.
			if !rt.Public {
				rx := f.fixtureFor(t, rt.Pattern, rt.Method)
				code, _, _ = f.do(t, rt.Method, rx.path, f.tokens["read"], rx.body)
				note(rt.Method, rt.Pattern, code)
			}

			// 3. An admin credential reaches the operation.
			ax := f.fixtureFor(t, rt.Pattern, rt.Method)
			code, _, _ = f.do(t, rt.Method, ax.path, f.tokens["admin"], ax.body)
			note(rt.Method, rt.Pattern, code)
			if rt.Method == "POST" && rt.Pattern == "/api/v1/auth/tokens" {
				// Token issue with a read credential is a documented refusal.
				code, _, _ = f.do(t, rt.Method, rt.Pattern, f.tokens["read"], ax.body)
				note(rt.Method, rt.Pattern, code)
			}

			// 4. A malformed body on a route that takes one is a 422.
			if hasRequestBody(doc, rt.Pattern, rt.Method) {
				code, body, _ := f.do(t, rt.Method, ax.path, f.tokens["admin"], json.RawMessage(`{"`))
				note(rt.Method, rt.Pattern, code)
				if code != http.StatusUnprocessableEntity {
					t.Fatalf("malformed body = %d, want 422 (%s)", code, truncate(body))
				}
			}

			// 5. An id that does not exist is a 404 on routes that name one.
			if strings.Contains(rt.Pattern, "{id}") {
				unknown := strings.Replace(rt.Pattern, "{id}", "no-such-id-999999", 1)
				code, _, _ = f.do(t, rt.Method, unknown, f.tokens["admin"], fx.body)
				note(rt.Method, rt.Pattern, code)
				if code != http.StatusNotFound {
					t.Fatalf("unknown id = %d, want 404", code)
				}
			}
		})
	}

	// Every idempotent route documents a 409. Seed an open claim for the fixture's admin
	// token and send the key: the middleware refuses before the handler, so the status is
	// observed without needing a body that differs.
	tokens, err := f.store.ListTokens(context.Background(), "bootstrap", "", 1)
	if err != nil || len(tokens) == 0 {
		t.Fatalf("admin token metadata: %v (%d rows)", err, len(tokens))
	}
	for _, rt := range f.server.Routes() {
		if !rt.Idempotent {
			continue
		}
		const key = "matrix-conflict"
		id := tokens[0].ID + "|" + rt.Method + " " + rt.Method + " " + rt.Pattern + "|" + key
		if _, err := f.store.ClaimIdempotent(context.Background(), id, tokens[0].ID, rt.Pattern, rt.Method, "seed"); err != nil {
			t.Fatalf("seed claim for %s %s: %v", rt.Method, rt.Pattern, err)
		}
		fx := f.fixtureFor(t, rt.Pattern, rt.Method)
		code, _, _ := f.doHeaders(t, rt.Method, fx.path, f.tokens["admin"], fx.body,
			map[string]string{"Idempotency-Key": key})
		note(rt.Method, rt.Pattern, code)
		if code != http.StatusConflict {
			t.Fatalf("%s %s with an open claim = %d, want 409", rt.Method, rt.Pattern, code)
		}
	}

	// The active-name rule: PUT /api/v1/policies/{id} declares 409. Exercise a rename collision so the
	// status is observed, not just documented. (POST /api/v1/policies observes its 409 in
	// the idempotent-claim block above.)
	collision, err := f.app.Policies.CreatePolicy(f.adminCtx(), policy.PolicySpec{
		Name: "matrix-name-collision", Mode: policy.ModeEnforce,
		Rules: []policy.Rule{{Pattern: "collision.example.com", Match: policy.MatchSubdomains, Action: policy.ActionNXDomain}},
	})
	if err != nil {
		t.Fatalf("seed collision policy: %v", err)
	}
	f.activate(t, collision.ID)
	code, _, _ := f.do(t, http.MethodPut, "/api/v1/policies/"+f.policy, f.tokens["admin"],
		policyBody("matrix-name-collision"))
	note("PUT", "/api/v1/policies/{id}", code)
	if code != http.StatusConflict {
		t.Fatalf("rename collision = %d, want 409", code)
	}

	// The active-name rule on revert: restoring a version restores its name. Rename a fresh policy, let
	// another active policy take the old name, then revert; the restore is the documented 409.
	revertOld := "matrix-revert-old"
	codeR, bodyR, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(revertOld))
	if codeR != http.StatusCreated {
		t.Fatalf("seed revert policy = %d (%s)", codeR, truncate(bodyR))
	}
	var revertSeed struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(bodyR, &revertSeed); err != nil {
		t.Fatalf("decode revert seed: %v", err)
	}
	f.activate(t, revertSeed.ID)
	if codeR, bodyR, _ = f.do(t, http.MethodPut, "/api/v1/policies/"+revertSeed.ID, f.tokens["admin"], policyBody("matrix-revert-new")); codeR != http.StatusOK {
		t.Fatalf("rename revert policy = %d (%s)", codeR, truncate(bodyR))
	}
	var revertHolder struct {
		ID string `json:"id"`
	}
	if codeR, bodyR, _ = f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody(revertOld)); codeR != http.StatusCreated {
		t.Fatalf("seed revert holder = %d (%s)", codeR, truncate(bodyR))
	}
	if err := json.Unmarshal(bodyR, &revertHolder); err != nil {
		t.Fatalf("decode revert holder: %v", err)
	}
	f.activate(t, revertHolder.ID)
	codeR, bodyR, _ = f.do(t, http.MethodPost, "/api/v1/policies/"+revertSeed.ID+"/revert", f.tokens["admin"],
		map[string]any{"version": 1})
	note("POST", "/api/v1/policies/{id}/revert", codeR)
	if codeR != http.StatusConflict {
		t.Fatalf("revert name collision = %d (%s), want 409", codeR, truncate(bodyR))
	}

	// M5: the decide route's 200 and 409. 401/403/400 are observed by the loop and the
	// self-approval probe; here a second admin approves, then deciding again is 409.
	if _, err := f.app.Auth.IssueToken(f.adminCtx(), app.TokenRequest{AgentID: "matrix-approver", Scopes: []app.Scope{app.ScopeAdmin}}); err != nil {
		t.Fatalf("issue approver: %v", err)
	}
	approver, err := f.app.Auth.IssueToken(f.adminCtx(), app.TokenRequest{AgentID: "matrix-approver-2", Scopes: []app.Scope{app.ScopeAdmin}})
	if err != nil {
		t.Fatalf("issue approver: %v", err)
	}
	codeA, bodyA, _ := f.do(t, http.MethodPost, "/api/v1/policies", f.tokens["admin"], policyBody("matrix-approval"))
	if codeA != http.StatusCreated {
		t.Fatalf("seed approval policy = %d (%s)", codeA, truncate(bodyA))
	}
	var seeded struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(bodyA, &seeded); err != nil {
		t.Fatalf("decode seeded policy: %v", err)
	}
	codeL, bodyL, _ := f.do(t, http.MethodGet, "/api/v1/approvals?state=pending", f.tokens["admin"], nil)
	if codeL != http.StatusOK {
		t.Fatalf("list approvals = %d (%s)", codeL, truncate(bodyL))
	}
	var listed struct {
		Approvals []struct {
			ID       string `json:"id"`
			ObjectID string `json:"object_id"`
		} `json:"approvals"`
	}
	if err := json.Unmarshal(bodyL, &listed); err != nil {
		t.Fatalf("decode approvals: %v", err)
	}
	approvalID := ""
	for _, a := range listed.Approvals {
		if a.ObjectID == seeded.ID {
			approvalID = a.ID
		}
	}
	if approvalID == "" {
		t.Fatal("no pending approval for the seeded policy")
	}
	codeD, bodyD, _ := f.do(t, http.MethodPost, "/api/v1/approvals/"+approvalID+"/decide", approver.Secret,
		map[string]any{"approve": true})
	note("POST", "/api/v1/approvals/{id}/decide", codeD)
	if codeD != http.StatusOK {
		t.Fatalf("approve = %d (%s)", codeD, truncate(bodyD))
	}
	codeD, bodyD, _ = f.do(t, http.MethodPost, "/api/v1/approvals/"+approvalID+"/decide", approver.Secret,
		map[string]any{"approve": true})
	note("POST", "/api/v1/approvals/{id}/decide", codeD)
	if codeD != http.StatusConflict {
		t.Fatalf("decide twice = %d (%s), want 409", codeD, truncate(bodyD))
	}

	// /readyz and its alias: the documented 200 is observed by the loop; the 503 was
	// produced against the cold fixture above.
	note("GET", "/readyz", http.StatusServiceUnavailable)
	note("GET", "/api/v1/health/ready", http.StatusServiceUnavailable)

	// A sync that succeeds is a 200; the fixture feed points at a closed port, so exercise a
	// real source here rather than documenting a code nothing can reach.
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 ads.example.com\n"))
	}))
	defer src.Close()
	good, err := f.app.Intelligence.CreateFeed(f.adminCtx(), app.FeedSpec{
		Name: "reachable", URL: src.URL, Dialect: "hosts", RefreshEvery: time.Hour,
		License: "CC0", TermsURL: "https://example.com/terms", AckBy: "agent:test",
	})
	if err != nil {
		t.Fatalf("reachable feed: %v", err)
	}
	// The documented 500 is a sync that could not form a verdict. Produce it the way an operator
	// meets it: hold the state file's write lock from a second connection past busy_timeout, so
	// the entry insert fails inside the syncer and the handler has no report to return.
	locker, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatalf("open second connection: %v", err)
	}
	lockConn, err := locker.Conn(context.Background())
	if err != nil {
		t.Fatalf("locker connection: %v", err)
	}
	if _, err := lockConn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatalf("take the write lock: %v", err)
	}
	code, body, _ := f.do(t, "POST", "/api/v1/feeds/"+good.ID+"/sync", f.tokens["admin"], nil)
	note("POST", "/api/v1/feeds/{id}/sync", code)
	if code != http.StatusInternalServerError {
		t.Fatalf("sync against a locked store = %d (%s), want 500", code, truncate(body))
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &problem); err != nil || problem.Code != "internal" {
		t.Fatalf("500 body = %s, want code internal", truncate(body))
	}
	if _, err := lockConn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatalf("release the write lock: %v", err)
	}
	_ = lockConn.Close()
	_ = locker.Close()

	code, body, _ = f.do(t, "POST", "/api/v1/feeds/"+good.ID+"/sync", f.tokens["admin"], nil)
	note("POST", "/api/v1/feeds/{id}/sync", code)
	if code != http.StatusOK {
		t.Fatalf("sync reachable feed = %d (%s)", code, truncate(body))
	}

	// Revert to a generation that never existed is the documented 404.
	code, _, _ = f.do(t, "POST", "/api/v1/publish/revert", f.tokens["admin"], map[string]any{"generation": 9999, "confirm": true})
	note("POST", "/api/v1/publish/revert", code)
	if code != http.StatusNotFound {
		t.Fatalf("revert to missing generation = %d, want 404", code)
	}

	// Contract 1.0.63's two routes: the 200s are observed by the loop above (the scope matrix
	// and the handler tests), and the codes that are only reachable on demand are produced here
	// rather than documented blind.
	codeS, bodyS, _ := f.do(t, http.MethodGet, "/api/v1/stats?window=nonsense", f.tokens["read"], nil)
	note("GET", "/api/v1/stats", codeS)
	if codeS != http.StatusUnprocessableEntity {
		t.Fatalf("stats with a nonsense window = %d (%s), want 422", codeS, truncate(bodyS))
	}
	codeDC, bodyDC, _ := f.do(t, http.MethodGet, "/api/v1/domains/example.test/clients?window=nonsense", f.tokens["read"], nil)
	note("GET", "/api/v1/domains/{domain}/clients", codeDC)
	if codeDC != http.StatusUnprocessableEntity {
		t.Fatalf("domain clients with a nonsense window = %d (%s), want 422", codeDC, truncate(bodyDC))
	}
	codeT, bodyT, _ := f.do(t, http.MethodPost, "/api/v1/policies/does-not-exist/test", f.tokens["read"], nil)
	note("POST", "/api/v1/policies/{id}/test", codeT)
	if codeT != http.StatusNotFound {
		t.Fatalf("probe of a missing policy = %d (%s), want 404", codeT, truncate(bodyT))
	}

	// A close without a note is the findings status route's documented 422: the note is the
	// "why" an operator reading the history acts on, and the service refuses to record a
	// close that does not carry one. The acknowledge above already observed the 200.
	codeF, bodyF, _ := f.do(t, http.MethodPost, "/api/v1/findings/"+f.finding+"/status",
		f.tokens["admin"], map[string]any{"status": "closed"})
	note("POST", "/api/v1/findings/{id}/status", codeF)
	if codeF != http.StatusUnprocessableEntity {
		t.Fatalf("close without a note = %d (%s), want 422", codeF, truncate(bodyF))
	}

	// A mark needs a note as well, and is refused for a finding that names no client.
	for _, probe := range []struct {
		client string
		body   map[string]any
		want   int
	}{
		{"c-probe", map[string]any{}, http.StatusUnprocessableEntity},
		{"c-probe", map[string]any{"note": "known", "ttl": "a month"}, http.StatusUnprocessableEntity},
		{"", map[string]any{"note": "known"}, http.StatusConflict},
	} {
		code, body, _ := f.do(t, http.MethodPost, "/api/v1/findings/"+f.createDisposableFinding(t, probe.client)+"/expected",
			f.tokens["admin"], probe.body)
		note("POST", "/api/v1/findings/{id}/expected", code)
		if code != probe.want {
			t.Fatalf("mark of client %q with %v = %d (%s), want %d", probe.client, probe.body, code, truncate(body), probe.want)
		}
	}

	// The intake's documented 429 is a spent per-credential rate. The shared fixture runs the
	// shipped default (600 records a minute), which a test cannot honestly exhaust, so the
	// observation runs on a fixture whose rate is one record a minute: the first batch spends
	// the bucket, and the second meets the refusal the rate exists to answer. The 200, 401,
	// 403 and 422 were observed by the loop above.
	tight := newFixtureEvidence(t, app.EvidencePolicy{RatePerMinute: 1})
	codeR, bodyR, _ = tight.do(t, http.MethodPost, "/api/v1/evidence", tight.tokens["admin"], evidenceBatch("rate"))
	if codeR != http.StatusOK {
		t.Fatalf("first batch against a one-record rate = %d (%s), want 200", codeR, truncate(bodyR))
	}
	codeR, bodyR, _ = tight.do(t, http.MethodPost, "/api/v1/evidence", tight.tokens["admin"], evidenceBatch("rate"))
	note("POST", "/api/v1/evidence", codeR)
	if codeR != http.StatusTooManyRequests {
		t.Fatalf("second batch against a one-record rate = %d (%s), want 429", codeR, truncate(bodyR))
	}
	var rateProblem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(bodyR, &rateProblem); err != nil || rateProblem.Code != "rate_limited" {
		t.Fatalf("429 body = %s, want code rate_limited", truncate(bodyR))
	}
	// The refusal is a counter the status read shows, so a submitter that floods is visible
	// as a number, not as rows.
	codeS, bodyS, _ = tight.do(t, http.MethodGet, "/api/v1/status", tight.tokens["read"], nil)
	if codeS != http.StatusOK {
		t.Fatalf("status after a rate refusal = %d (%s)", codeS, truncate(bodyS))
	}
	var st struct {
		Evidence *struct {
			RateRefusals int64 `json:"rate_refusals"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(bodyS, &st); err != nil || st.Evidence == nil {
		t.Fatalf("status has no evidence section: %v (%s)", err, truncate(bodyS))
	}
	if st.Evidence.RateRefusals != 1 {
		t.Fatalf("evidence rate_refusals = %d, want 1", st.Evidence.RateRefusals)
	}

	for path, ops := range doc.Paths {
		for method, op := range ops {
			m := strings.ToUpper(method)
			got := observed[m+" "+path]
			want := map[int]bool{}
			for code := range op.Responses {
				if code == "default" {
					continue
				}
				var n int
				_, _ = fmt.Sscanf(code, "%d", &n)
				want[n] = true
			}
			for code := range want {
				if !got[code] {
					t.Errorf("%s %s documents %d but the test never saw it", m, path, code)
				}
			}
			for code := range got {
				if !want[code] {
					t.Errorf("%s %s returned %d, which the document does not declare", m, path, code)
				}
			}
		}
	}
}

func hasRequestBody(doc openAPIDoc, path, method string) bool {
	raw, err := os.ReadFile("../../docs/openapi.json")
	if err != nil {
		return false
	}
	var generic struct {
		Paths map[string]map[string]struct {
			RequestBody any `json:"requestBody"`
		} `json:"paths"`
	}
	if json.Unmarshal(raw, &generic) != nil {
		return false
	}
	op, ok := generic.Paths[path][strings.ToLower(method)]
	return ok && op.RequestBody != nil
}

// TestOpenAPIOutcomeVocabulary proves the published enum and the emitted set are the same list.
// The outcome is how an operator learns whether a sync wrote, kept or refused; a value the code
// emits but the schema omits is one a generated client will treat as invalid, and a value the
// schema lists but nothing emits sends the reader looking for a verdict that never arrives.
//
// Order is not part of the contract: a JSON Schema enum is a set, and the published list is
// already not the order ingest.Outcomes() reads in (the schema leads with `truncated` where the
// code leaves it until after `refused_empty`). This comparison is therefore a set comparison on
// purpose — reordering either side is a documentation edit, not a contract break. What is
// pinned is membership in both directions.
func TestOpenAPIOutcomeVocabulary(t *testing.T) {
	doc := loadOpenAPI(t)
	raw, ok := doc.Components.Schemas["SyncReport"]
	if !ok {
		t.Fatal("docs/openapi.json has no SyncReport schema")
	}
	var schema struct {
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("SyncReport is not an object schema: %v", err)
	}
	outcome, ok := schema.Properties["outcome"]
	if !ok {
		t.Fatal("SyncReport has no outcome property")
	}
	if len(outcome.Enum) == 0 {
		t.Fatal("SyncReport.outcome names no values, so a client cannot tell one verdict from another")
	}

	published := map[string]bool{}
	for _, v := range outcome.Enum {
		published[v] = true
	}
	emitted := map[string]bool{}
	for _, v := range ingest.Outcomes() {
		emitted[v] = true
		if !published[v] {
			t.Errorf("the code emits outcome %q but SyncReport.outcome does not list it", v)
		}
	}
	for _, v := range outcome.Enum {
		if !emitted[v] {
			t.Errorf("SyncReport.outcome lists %q but the code has no verdict by that name", v)
		}
	}
}

// TestOpenAPIDialectVocabulary ties the published FeedSpec.dialect enum to the formats this
// build can actually sync. Without it the two lists drift silently: a dialect the code accepts
// disappears from the document and a generated client stops offering it, or the document offers
// a name with no adapter behind it, which registers a feed that refuses every sync. The list is
// read from intelligence.Dialects, the same list the registration rule answers from, so there is
// one source of truth rather than a retyped copy.
func TestOpenAPIDialectVocabulary(t *testing.T) {
	doc := loadOpenAPI(t)
	raw, ok := doc.Components.Schemas["FeedSpec"]
	if !ok {
		t.Fatal("docs/openapi.json has no FeedSpec schema")
	}
	var schema struct {
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("FeedSpec is not an object schema: %v", err)
	}
	dialect, ok := schema.Properties["dialect"]
	if !ok {
		t.Fatal("FeedSpec has no dialect property")
	}
	if len(dialect.Enum) == 0 {
		t.Fatal("FeedSpec.dialect names no values, so a client cannot know which dialects exist")
	}

	published := map[string]bool{}
	for _, v := range dialect.Enum {
		published[v] = true
	}
	supported := map[string]bool{}
	for _, f := range intelligence.Dialects {
		supported[f] = true
		if !published[f] {
			t.Errorf("this build syncs dialect %q but FeedSpec.dialect does not list it", f)
		}
	}
	for _, v := range dialect.Enum {
		if !supported[v] {
			t.Errorf("FeedSpec.dialect lists %q but this build has no format by that name", v)
		}
	}
	// The enum must not admit a value the registration rule rejects: a published name that fails
	// it is a promise the API keeps refusing.
	for _, v := range dialect.Enum {
		if !intelligence.Parseable(v) {
			t.Errorf("FeedSpec.dialect lists %q, but storage.Format(%q).Supported() is false, so a client following the document is refused at registration", v, v)
		}
	}
}

// TestUndeclaredRouteIsProblemJSON is the other half of a closed surface: anything not in
// the table is a typed 404, not the mux's plain-text default.
func TestUndeclaredRouteIsProblemJSON(t *testing.T) {
	f := newFixture(t)
	for _, probe := range []struct{ method, path string }{
		{"GET", "/api/v1/nope"},
		{"POST", "/api/v1/feeds/1/nope"},
		{"GET", "/api/v1/"},
		{"DELETE", "/healthz"},
		{"GET", "/api/v2/feeds"},
	} {
		code, body, hdr := f.do(t, probe.method, probe.path, f.tokens["admin"], nil)
		if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 404/405", probe.method, probe.path, code)
		}
		if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
			t.Errorf("%s %s content-type = %q, want problem+json", probe.method, probe.path, ct)
		}
		var problem struct {
			Code      string `json:"code"`
			Status    int    `json:"status"`
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(body, &problem); err != nil {
			t.Fatalf("%s %s body is not JSON: %v (%s)", probe.method, probe.path, err, truncate(body))
		}
		if problem.Code == "" || problem.RequestID == "" {
			t.Errorf("%s %s problem = %+v, want code and request_id", probe.method, probe.path, problem)
		}
	}
}
