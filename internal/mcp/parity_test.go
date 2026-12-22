package mcp

// Surface parity, proved against artefacts that SHIP rather than against files only the internal
// tree holds.
//
// Two fixtures, both generated and both published:
//
//	docs/public-contract/route-table.json    the REST route set, generated from the normative table
//	docs/public-contract/parity-audit.json   the route↔tool mapping, the exemptions, generated from
//	                                         the internal audit document
//
// plus the tool registry itself. Nothing here opens an internal contract document: those are
// internal process, they do not ship, and a test that needed one would skip or fail in an exported
// tree. This project refuses skips, so the facts they carry were moved into the fixtures
// (D75(a)) — same facts, public home, drift-guarded the same way as the route table.
//
// There is deliberately no Go mapping table. A test that agrees with the code because a human retyped
// the same list on both sides proves only that the retyping happened twice; a mapping kept in Go beside
// a mapping kept in markdown is the same defect one level down. The generated audit is the link, and
// when it goes stale the regeneration diff in the gate says so.
//
// The comparison lives in reconcile(), a pure function over lists. Nothing in it reads a file,
// builds a router or registers a tool, so each direction is proved by the table test at the bottom
// on synthetic input a real tree does not have to contain.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/nextgridit-team/aegis-dns/internal/jsonkeys"
)

// route is one row of the normative table.
type route struct {
	Method  string
	Pattern string
}

func (r route) String() string { return r.Method + " " + r.Pattern }

// toolView is the part of a tool this check reads: identity, the scope it declares, and whether
// it mutates. A value type, so reconcile can be fed synthetic tools.
type toolView struct {
	Name     string
	Scope    string // "" means the tool declares no scope and the service decides
	Mutating bool
}

// declaration is the audit reduced to the facts the comparison needs. Every field is parsed from
// the document; none is written by hand.
type declaration struct {
	// scope is §1's "Min scope" column, per route.
	scope map[string]string
	// routeToTool is §1's "MCP tool" column for the rows that name one.
	routeToTool map[string]string
	// routeArgued is §1's rows that name no tool, each with the § its note cites.
	routeArgued map[string]string
	// toolRoute is §2's "Route" column for the tools that have one.
	toolRoute map[string]string
	// toolNoRoute is §2's tools whose route cell declares a finding, with the § cited.
	toolNoRoute map[string]string
	// sections is every "### N.M" heading that exists, so a citation to a deleted section is a
	// failure rather than a dangling pointer.
	sections map[string]bool
	// routes is §1's route set: the audit's own reading of Appendix R.
	routes map[string]bool
}

func newDeclaration() declaration {
	return declaration{
		scope:       map[string]string{},
		routeToTool: map[string]string{},
		routeArgued: map[string]string{},
		toolRoute:   map[string]string{},
		toolNoRoute: map[string]string{},
		sections:    map[string]bool{},
		routes:      map[string]bool{},
	}
}

// reconcile compares the contract's route table with the registry, using the audit as the link,
// and returns one line per defect in a stable order. An empty result is parity.
//
// Both directions are checked, and so are the links: a declaration naming a route or a tool that
// no longer exists is a finding, because a stale declaration excuses an orphan.
func reconcile(contract []route, tools []toolView, d declaration) []string {
	var out []string
	byName := make(map[string]toolView, len(tools))
	for _, t := range tools {
		byName[t.Name] = t
	}
	contractSet := make(map[string]bool, len(contract))
	for _, r := range contract {
		contractSet[r.String()] = true
	}

	// Forward: every route in the contract is faced by a tool, or is declared with a reason.
	for _, r := range contract {
		key := r.String()
		if tool, mapped := d.routeToTool[key]; mapped {
			tv, ok := byName[tool]
			if !ok {
				out = append(out, fmt.Sprintf("route %s maps to tool %q, which the tool registry does not hold", key, tool))
				continue
			}
			if msg := scopeMismatch(key, tool, d.scope[key], tv.Scope); msg != "" {
				out = append(out, msg)
			}
			continue
		}
		if sec, argued := d.routeArgued[key]; argued {
			if sec == "" {
				out = append(out, fmt.Sprintf("route %s is declared without a tool and without a cited section: an exemption has to name its reason", key))
			} else if !d.sections[sec] {
				out = append(out, fmt.Sprintf("route %s is exempted by §%s, which does not exist in the audit", key, sec))
			}
			continue
		}
		out = append(out, fmt.Sprintf("route %s has no MCP tool and no declared exemption: an operation an agent cannot reach", key))
	}

	// Reverse: every tool is a route's face, or a declared finding with its reason.
	claimed := map[string]bool{}
	for _, tool := range d.routeToTool {
		claimed[tool] = true
	}
	for _, t := range tools {
		if claimed[t.Name] {
			continue
		}
		if sec, declared := d.toolNoRoute[t.Name]; declared {
			if sec == "" {
				out = append(out, fmt.Sprintf("tool %q is declared to have no route without a cited section", t.Name))
			} else if !d.sections[sec] {
				out = append(out, fmt.Sprintf("tool %q has no route, declared by §%s, which does not exist in the audit", t.Name, sec))
			}
			continue
		}
		out = append(out, fmt.Sprintf("tool %q has no REST route and no declared finding: a tool an agent can call with no operation behind it", t.Name))
	}

	// The links themselves: a declaration that outlives its subject does not excuse anything, it
	// hides the next orphan behind a name that no longer means what it says.
	for key := range d.routeToTool {
		if !contractSet[key] {
			out = append(out, fmt.Sprintf("the audit maps route %s, which Appendix R does not list", key))
		}
	}
	for key := range d.routeArgued {
		if !contractSet[key] {
			out = append(out, fmt.Sprintf("the audit exempts route %s, which Appendix R does not list", key))
		}
	}
	for tool, r := range d.toolRoute {
		if _, ok := byName[tool]; !ok {
			out = append(out, fmt.Sprintf("the audit gives tool %q a route, and the registry does not hold it", tool))
		}
		if !contractSet[r] {
			out = append(out, fmt.Sprintf("the audit gives tool %q the route %s, which Appendix R does not list", tool, r))
		}
	}
	for tool := range d.toolNoRoute {
		if _, ok := byName[tool]; !ok {
			out = append(out, fmt.Sprintf("the audit declares tool %q to have no route, and the registry does not hold it", tool))
		}
	}

	// The audit's reading of the table against the table: an audit that silently omits a row it
	// should have audited is the omission-versus-exemption hazard §3 exists to prevent.
	for key := range contractSet {
		if !d.routes[key] {
			out = append(out, fmt.Sprintf("Appendix R lists %s but the audit's §1 table does not: an unaudited route", key))
		}
	}
	for key := range d.routes {
		if !contractSet[key] {
			out = append(out, fmt.Sprintf("the audit's §1 table lists %s but Appendix R does not", key))
		}
	}

	sort.Strings(out)
	return out
}

// scopeMismatch applies the audit's §1 equivalence: the two `public` reads and
// `admin-known-or-bootstrap` are decided by the service, so those rows require a tool that
// declares no scope of its own; every other row requires the same scope on both faces.
func scopeMismatch(key, tool, want, got string) string {
	switch want {
	case "public", "admin-known-or-bootstrap":
		if got != "" {
			return fmt.Sprintf("route %s is %s but tool %q declares scope %q: that decision belongs to the service", key, want, tool, got)
		}
		return ""
	}
	if want != "" && got != want {
		return fmt.Sprintf("route %s requires %s but tool %q declares %q", key, want, tool, got)
	}
	return ""
}

// --- the fixtures ---------------------------------------------------------------------------

// fixtureDir is where the published fixtures live, relative to this package.
var fixtureDir = filepath.Join("..", "..", "docs", "public-contract")

type routeTableFixture struct {
	ContractVersion string `json:"contract_version"`
	Routes          []struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	} `json:"routes"`
}

type auditFixture struct {
	ContractVersion string `json:"contract_version"`
	Routes          []struct {
		Method    string `json:"method"`
		Path      string `json:"path"`
		Scope     string `json:"scope"`
		Tool      string `json:"tool"`
		Exemption string `json:"exemption"`
	} `json:"routes"`
	Tools []struct {
		Name    string `json:"name"`
		Route   string `json:"route"`
		Finding string `json:"finding"`
	} `json:"tools"`
	Exemptions []struct {
		ID      string `json:"id"`
		Kind    string `json:"kind"`
		Subject string `json:"subject"`
		Title   string `json:"title"`
	} `json:"exemptions"`
}

func readFixture(t *testing.T, name string, into any) {
	t.Helper()
	path := filepath.Join(fixtureDir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v — the fixture ships with the tree; if it is missing the export is incomplete, not the test", path, err)
	}
	if err := decodeDocument(path, raw, into); err != nil {
		t.Fatal(err)
	}
}

// loadFixture is readFixture without the test handle: read the file, refuse a repeated key, then
// decode. It exists so a test can observe a refusal from a fixture on disk — a *testing.T that
// reports a failure cannot be asked afterwards whether it failed.
func loadFixture(path string, into any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return decodeDocument(path, raw, into)
}

// TestLoadFixtureRefusesARepeatedKeyInAFile checks the whole read path, not just the checker: a
// fixture on disk whose bytes repeat a key is refused, naming the file and the key. readFixture
// is this path plus a test handle. Proved by removal: decode through a plain json.Unmarshal in
// loadFixture and this test decodes the document instead of refusing it.
func TestLoadFixtureRefusesARepeatedKeyInAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "route-table.json")
	if err := os.WriteFile(path,
		[]byte(`{"contract_version":"x","routes":[],"routes":[{"method":"GET","path":"/api/v1/x"}]}`), 0o600); err != nil {
		t.Fatalf("write the duplicate-bearing fixture: %v", err)
	}
	var fx routeTableFixture
	err := loadFixture(path, &fx)
	if err == nil {
		t.Fatal("a route table read from disk with a repeated key decoded: the parity check would grade the last-wins half")
	}
	for _, want := range []string{"route-table.json", `"routes"`, "appears twice"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err.Error(), want)
		}
	}

	// The same path must load the shipped fixture.
	if err := loadFixture(filepath.Join(fixtureDir, "route-table.json"), &fx); err != nil {
		t.Fatalf("the shipped route table is refused: %v", err)
	}
}

// decodeDocument refuses a document whose bytes repeat a key inside one object, then decodes it.
//
// A plain json.Unmarshal keeps the last value and silently drops the earlier one, so a fixture
// with a duplicated key decodes cleanly and this package's parity claims are checked against half
// the document. The bytes are checked first (jsonkeys.Reject), and the failure names the file and
// the duplicated key.
func decodeDocument(path string, raw []byte, into any) error {
	if err := jsonkeys.Reject(raw); err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("decode %s: %v", path, err)
	}
	return nil
}

// TestReadFixtureRefusesARepeatedKey proves the parity fixtures are checked for a repeated key
// before they are decoded. It feeds decodeDocument the shape readFixture decodes from
// route-table.json with "routes" written twice: a bare json.Unmarshal keeps the last (empty) copy
// and would agree with every bug, so removing jsonkeys.Reject must fail this test.
func TestReadFixtureRefusesARepeatedKey(t *testing.T) {
	raw := []byte(`{"contract_version":"x","routes":[],"routes":[{"method":"GET","path":"/api/v1/x"}]}`)
	var fx routeTableFixture
	err := decodeDocument("route-table.json", raw, &fx)
	if err == nil {
		t.Fatal("a route table with a repeated key decoded: the parity check would grade the last-wins half")
	}
	for _, want := range []string{"route-table.json", `"routes"`, "appears twice"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err.Error(), want)
		}
	}
}

// contractRoutes is the published route set: the audit's and this test's shared input.
func contractRoutes(t *testing.T) ([]route, string) {
	t.Helper()
	var fx routeTableFixture
	readFixture(t, "route-table.json", &fx)
	if len(fx.Routes) == 0 {
		t.Fatal("route-table.json holds no routes; a fixture that parses to nothing agrees with every bug")
	}
	out := make([]route, 0, len(fx.Routes))
	for _, r := range fx.Routes {
		out = append(out, route{Method: r.Method, Pattern: r.Path})
	}
	return out, fx.ContractVersion
}

// auditDeclaration reduces the published audit fixture to the facts reconcile reads.
func auditDeclaration(t *testing.T) (declaration, auditFixture) {
	t.Helper()
	var fx auditFixture
	readFixture(t, "parity-audit.json", &fx)
	if len(fx.Routes) == 0 || len(fx.Tools) == 0 {
		t.Fatalf("parity-audit.json parsed to %d routes and %d tools; empty input agrees with every bug", len(fx.Routes), len(fx.Tools))
	}
	d := newDeclaration()
	for _, e := range fx.Exemptions {
		// Citations resolve to the catalogue itself: an exemption that names a § nobody defined is
		// a dangling pointer, and reconcile reports it.
		d.sections[e.ID] = true
	}
	for _, r := range fx.Routes {
		key := route{Method: r.Method, Pattern: r.Path}.String()
		d.routes[key] = true
		d.scope[key] = r.Scope
		switch {
		case r.Tool != "":
			d.routeToTool[key] = r.Tool
		case r.Exemption != "":
			d.routeArgued[key] = r.Exemption
		default:
			t.Fatalf("audit route %s names neither a tool nor an exemption: the fixture must carry one", key)
		}
	}
	for _, tl := range fx.Tools {
		switch {
		case tl.Route != "":
			d.toolRoute[tl.Name] = tl.Route
		case tl.Finding != "":
			d.toolNoRoute[tl.Name] = tl.Finding
		default:
			t.Fatalf("audit tool %q names neither a route nor a finding", tl.Name)
		}
	}
	return d, fx
}

// registry is Catalog() reduced to what the comparison reads.
func registry() []toolView {
	var out []toolView
	for _, tl := range Catalog() {
		out = append(out, toolView{Name: tl.Name, Scope: string(tl.Scope), Mutating: tl.Mutating})
	}
	return out
}

// --- the real run ----------------------------------------------------------------------------

// TestParityAcrossFixtures reconciles the published route set with the registry, using the
// published audit as the link.
func TestParityAcrossFixtures(t *testing.T) {
	d, _ := auditDeclaration(t)
	contract, _ := contractRoutes(t)

	if len(d.routeToTool) == 0 {
		t.Fatal("parity-audit.json parsed to zero mapped routes: the fixture no longer carries the mapping")
	}
	for _, f := range reconcile(contract, registry(), d) {
		t.Error(f)
	}
}

// TestParityCounts states the size of each side, so a fixture that silently loses half its rows is
// a failure rather than a smaller comparison that still passes.
//
// The counts are stated as they are, not as symmetry would like them: 32 routes face 32 tools
// (one of them the GET /api/v1/status alias) plus two documented route exemptions. Not "32 vs 32"
// flatly - two routes genuinely have no tool, and a test that demanded one for each would force a
// second tool over a single service method, which the registry forbids.
func TestParityCounts(t *testing.T) {
	d, fx := auditDeclaration(t)
	contract, _ := contractRoutes(t)

	if len(contract) != 34 {
		t.Errorf("route-table.json lists %d routes, want 34", len(contract))
	}
	if len(fx.Routes) != 34 {
		t.Errorf("parity-audit.json audits %d routes, want 34", len(fx.Routes))
	}
	if len(fx.Tools) != 32 {
		t.Errorf("parity-audit.json declares %d tools, want 32", len(fx.Tools))
	}
	if got := len(Catalog()); got != 32 {
		t.Errorf("the registry holds %d tools, want 32", got)
	}
	if got := len(d.routeToTool); got != 32 {
		t.Errorf("%d routes map to a tool, want 32", got)
	}

	// Exemptions: exactly the two route-level ones, each naming a route that really has no tool,
	// and nothing else exempt. A third exemption appearing here is how a boundary widens quietly.
	var routeExemptions, toolFindings int
	for _, e := range fx.Exemptions {
		switch e.Kind {
		case "route":
			routeExemptions++
		case "tool":
			toolFindings++
		default:
			t.Errorf("exemption %s has kind %q, want route or tool", e.ID, e.Kind)
		}
	}
	if routeExemptions != 2 {
		t.Errorf("%d route exemptions, want 2", routeExemptions)
	}
	// §3.3 records a finding that has since been fixed: events.list now has GET /api/v1/events in
	// both tables, so nothing cites the finding. The catalogue keeps it because the audit document
	// keeps it, and this asserts the thing that matters — an uncited entry exempts nothing, and no
	// tool is currently exempt.
	if toolFindings > 1 {
		t.Errorf("%d tool-level findings, want at most the one historical entry (§3.3)", toolFindings)
	}
	if len(d.toolNoRoute) != 0 {
		t.Errorf("%d tools claim a finding in the fixture, want 0: every tool has a route", len(d.toolNoRoute))
	}
	cited := map[string]bool{}
	for _, sec := range d.routeArgued {
		cited[sec] = true
	}
	for _, sec := range d.toolNoRoute {
		cited[sec] = true
	}
	for _, e := range fx.Exemptions {
		if e.Kind == "tool" && cited[e.ID] {
			t.Errorf("tool finding %s is cited by a live declaration; it should have been removed from the audit or given a subject", e.ID)
		}
	}
	if got := len(d.routeArgued); got != 2 {
		t.Errorf("%d routes are exempted in the fixture, want 2", got)
	}
	for key := range d.routeArgued {
		if _, mapped := d.routeToTool[key]; mapped {
			t.Errorf("route %s is both mapped and exempted", key)
		}
	}
	if total := len(d.routeToTool) + len(d.routeArgued); total != 34 {
		t.Errorf("32 mapped + %d exempt = %d, want 32 + 2 = 34: 32 routes face 32 tools plus 2 exemptions", len(d.routeArgued), total)
	}
}

// TestFixturesDescribeTheSameContract keeps the two published fixtures on one contract version: a
// route table regenerated without the audit is how the two drift into describing different trees.
func TestFixturesDescribeTheSameContract(t *testing.T) {
	var rt routeTableFixture
	readFixture(t, "route-table.json", &rt)
	var au auditFixture
	readFixture(t, "parity-audit.json", &au)
	if rt.ContractVersion == "" || au.ContractVersion == "" {
		t.Fatalf("contract versions missing: route-table %q, parity-audit %q", rt.ContractVersion, au.ContractVersion)
	}
	if rt.ContractVersion != au.ContractVersion {
		t.Fatalf("route-table.json is at contract %s but parity-audit.json at %s: regenerate both", rt.ContractVersion, au.ContractVersion)
	}
}

// TestRegistryIsNotPickable is a paste-guard: registry() must be the whole catalogue, not a subset
// a later edit could trim to make the parity pass.
func TestRegistryIsNotPickable(t *testing.T) {
	got := registry()
	if len(got) != len(Catalog()) {
		t.Fatalf("registry() holds %d tools, Catalog() %d", len(got), len(Catalog()))
	}
	if _, err := json.Marshal(got); err != nil {
		t.Fatalf("registry is not encodable: %v", err)
	}
}

// TestReconcileProvesBothDirections table-tests reconcile without touching a file, a router or
// the registry, so each branch is exercised by input a real tree may never contain. Removing a
// route from the contract list exercises the reverse direction; removing a tool exercises the
// forward one; neither can fail to build.
func TestReconcileProvesBothDirections(t *testing.T) {
	feedsList := route{"GET", "/api/v1/feeds"}
	feedsCreate := route{"POST", "/api/v1/feeds"}
	events := route{"GET", "/api/v1/events"}
	health := route{"GET", "/api/v1/health/live"}
	allRoutes := []route{feedsList, feedsCreate, events, health}

	tools := []toolView{
		{Name: "feeds.list", Scope: "read"},
		{Name: "feeds.create", Scope: "admin", Mutating: true},
		{Name: "events.list", Scope: "read"},
		{Name: "health.healthz"},
	}

	base := func() declaration {
		d := newDeclaration()
		for _, r := range allRoutes {
			d.routes[r.String()] = true
		}
		d.sections["3.1"] = true
		d.sections["3.3"] = true
		d.scope["GET /api/v1/feeds"] = "read"
		d.scope["POST /api/v1/feeds"] = "admin"
		d.scope["GET /api/v1/health/live"] = "public"
		d.routeToTool["GET /api/v1/feeds"] = "feeds.list"
		d.routeToTool["POST /api/v1/feeds"] = "feeds.create"
		d.routeToTool["GET /api/v1/health/live"] = "health.healthz"
		d.routeArgued["GET /api/v1/events"] = "3.3"
		d.toolNoRoute["events.list"] = "3.3"
		return d
	}

	cases := []struct {
		name   string
		routes []route
		tools  []toolView
		mut    func(*declaration)
		want   []string
	}{
		{
			name: "clean: every route faced, every tool routed or declared",
			want: nil,
		},
		{
			// Forward direction by removal: the tool that faced this route is taken away.
			name: "forward: a route with no tool and no exemption",
			mut: func(d *declaration) {
				delete(d.routeToTool, "POST /api/v1/feeds")
			},
			want: []string{
				"route POST /api/v1/feeds has no MCP tool and no declared exemption: an operation an agent cannot reach",
				`tool "feeds.create" has no REST route and no declared finding: a tool an agent can call with no operation behind it`,
			},
		},
		{
			// A mapped tool the registry dropped is both a broken link and a lost tool.
			name: "forward: a tool the registry does not hold",
			mut: func(d *declaration) {
				d.routeToTool["GET /api/v1/feeds"] = "feeds.listall"
			},
			want: []string{
				`route GET /api/v1/feeds maps to tool "feeds.listall", which the tool registry does not hold`,
				`tool "feeds.list" has no REST route and no declared finding: a tool an agent can call with no operation behind it`,
			},
		},
		{
			// Reverse direction by removal: the contract drops a route the audit still maps. The
			// mapping is now a claim about a route that does not exist, which is what a removal
			// looks like from the tool side.
			name:   "reverse: a contract route removed while the audit still maps it",
			routes: []route{feedsList, events, health},
			mut: func(d *declaration) {
				delete(d.routes, "POST /api/v1/feeds")
				delete(d.scope, "POST /api/v1/feeds")
			},
			want: []string{
				"the audit maps route POST /api/v1/feeds, which Appendix R does not list",
			},
		},
		{
			// And with the audit updated too: the tool is left with nothing behind it, which is
			// the orphan M3.5 criterion 2 names ("a tool … has no audit trail behind it").
			name:   "reverse: a route removed from the table and the audit, leaving the tool",
			routes: []route{feedsList, events, health},
			mut: func(d *declaration) {
				delete(d.routes, "POST /api/v1/feeds")
				delete(d.scope, "POST /api/v1/feeds")
				delete(d.routeToTool, "POST /api/v1/feeds")
			},
			want: []string{
				`tool "feeds.create" has no REST route and no declared finding: a tool an agent can call with no operation behind it`,
			},
		},
		{
			name: "exemption citing a deleted section",
			mut: func(d *declaration) {
				d.routeArgued["GET /api/v1/events"] = "3.9"
			},
			want: []string{
				"route GET /api/v1/events is exempted by §3.9, which does not exist in the audit",
			},
		},
		{
			name: "exemption with no reason",
			mut: func(d *declaration) {
				d.routeArgued["GET /api/v1/events"] = ""
			},
			want: []string{
				"route GET /api/v1/events is declared without a tool and without a cited section: an exemption has to name its reason",
			},
		},
		{
			name: "a declaration outliving its route",
			mut: func(d *declaration) {
				d.routeToTool["DELETE /api/v1/feeds/{id}"] = "feeds.delete"
			},
			want: []string{
				"the audit maps route DELETE /api/v1/feeds/{id}, which Appendix R does not list",
			},
		},
		{
			name: "scope disagreement",
			mut: func(d *declaration) {
				d.scope["POST /api/v1/feeds"] = "read"
			},
			want: []string{
				`route POST /api/v1/feeds requires read but tool "feeds.create" declares "admin"`,
			},
		},
		{
			// The §1 equivalence: a public row's tool must declare no scope of its own.
			name: "public row whose tool declares a scope",
			tools: []toolView{
				{Name: "feeds.list", Scope: "read"},
				{Name: "feeds.create", Scope: "admin", Mutating: true},
				{Name: "events.list", Scope: "read"},
				{Name: "health.healthz", Scope: "read"},
			},
			want: []string{
				`route GET /api/v1/health/live is public but tool "health.healthz" declares scope "read": that decision belongs to the service`,
			},
		},
		{
			// An audit that drops a row it should have audited: the omission hazard.
			name: "the audit omits a contract route",
			mut: func(d *declaration) {
				delete(d.routes, "GET /api/v1/health/live")
				delete(d.routeToTool, "GET /api/v1/health/live")
				delete(d.scope, "GET /api/v1/health/live")
			},
			want: []string{
				"Appendix R lists GET /api/v1/health/live but the audit's §1 table does not: an unaudited route",
				"route GET /api/v1/health/live has no MCP tool and no declared exemption: an operation an agent cannot reach",
				`tool "health.healthz" has no REST route and no declared finding: a tool an agent can call with no operation behind it`,
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base()
			if c.mut != nil {
				c.mut(&d)
			}
			routes, tl := c.routes, c.tools
			if routes == nil {
				routes = allRoutes
			}
			if tl == nil {
				tl = tools
			}
			got := reconcile(routes, tl, d)
			if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}
}
