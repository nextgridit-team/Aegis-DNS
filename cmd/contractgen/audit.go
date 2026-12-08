package main

// The parity-audit fixture: the route↔tool mapping in a form that ships.
//
// The mapping lives in the internal audit document (docs/lanes/PARITY-AUDIT.md), which is process
// record and is not published. internal/mcp's parity test needs the mapping to exist at run time in
// an exported tree and this project refuses skips, so the same facts are generated here into
// docs/public-contract/parity-audit.json: one row per Appendix R route (with the tool that serves
// it, or the exemption that says why nothing does), one row per MCP tool (with its route, or the
// finding that says why it has none), and the exemption catalogue itself so "nothing else is
// exempt" is checkable rather than asserted.
//
// It is generated, not hand-maintained: `make contract-fixture` writes it, the gate regenerates and
// diffs it in the internal tree, and an exported tree verifies what shipped through parity_test.go.

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

type auditFixture struct {
	ContractVersion string       `json:"contract_version"`
	Routes          []auditRoute `json:"routes"`
	Tools           []auditTool  `json:"tools"`
	Exemptions      []auditRule  `json:"exemptions"`
}

// auditRoute is one Appendix R route as the audit declares it.
type auditRoute struct {
	Method    string `json:"method"`
	Path      string `json:"path"`
	Scope     string `json:"scope"`
	Tool      string `json:"tool,omitempty"`
	Exemption string `json:"exemption,omitempty"`
}

// auditTool is one MCP tool as the audit declares it.
type auditTool struct {
	Name    string `json:"name"`
	Route   string `json:"route,omitempty"`
	Finding string `json:"finding,omitempty"`
}

// auditRule is one documented exemption: an id, what it exempts, and why.
type auditRule struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Title   string `json:"title"`
}

var (
	auditHeadingRe = regexp.MustCompile(`(?m)^###\s+(3\.\d+)\s+(.*)$`)
	auditCiteRe    = regexp.MustCompile(`§(3\.\d+)`)
	auditRouteRe   = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\s+(/\S+)`)
	auditSubjectRe = regexp.MustCompile("`([^`]+)`")
)

// writeParityAudit parses the audit document and writes the fixture.
func writeParityAudit(auditPath, outPath, version string) error {
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", auditPath, err)
	}
	fx, err := buildParityAudit(string(raw), version)
	if err != nil {
		return fmt.Errorf("%s: %w", auditPath, err)
	}
	body, err := json.MarshalIndent(fx, "", "  ")
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	body = append(body, '\n')
	if err := os.MkdirAll(dirOf(outPath), 0o755); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	if err := os.WriteFile(outPath, body, 0o644); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// buildParityAudit is the pure half, so the parse can be exercised without a file.
func buildParityAudit(md, version string) (auditFixture, error) {
	fx := auditFixture{ContractVersion: version}

	// §1: forward, route → tool (or → the exemption that argues why there is none).
	forward := mdTableRows(md, "| # | Method | Pattern |")
	if len(forward) == 0 {
		return fx, fmt.Errorf("§1 table not found (header '| # | Method | Pattern |')")
	}
	for _, cells := range forward {
		if len(cells) < 6 {
			return fx, fmt.Errorf("§1 row has %d cells, want 6: %v", len(cells), cells)
		}
		r := auditRoute{Method: cells[1], Path: mdUnquote(cells[2]), Scope: mdUnquote(cells[3])}
		if tool := mdToolName(cells[4]); tool != "" {
			r.Tool = tool
		} else {
			r.Exemption = firstAuditCite(cells[5])
			if r.Exemption == "" {
				return fx, fmt.Errorf("§1 row %s %s maps to no tool and cites no exemption: the audit must argue it", r.Method, r.Path)
			}
		}
		fx.Routes = append(fx.Routes, r)
	}

	// §2: reverse, tool → route (or → the finding that argues why it has none).
	reverse := mdTableRows(md, "| MCP tool | Declared scope |")
	if len(reverse) == 0 {
		return fx, fmt.Errorf("§2 table not found (header '| MCP tool | Declared scope |')")
	}
	for _, cells := range reverse {
		if len(cells) < 5 {
			return fx, fmt.Errorf("§2 row has %d cells, want 5: %v", len(cells), cells)
		}
		name := mdUnquote(cells[0])
		if name == "" {
			continue
		}
		t := auditTool{Name: name}
		if m := auditRouteRe.FindStringSubmatch(mdUnquote(cells[4])); m != nil {
			t.Route = m[1] + " " + m[2]
		} else {
			t.Finding = firstAuditCite(cells[4])
			if t.Finding == "" {
				return fx, fmt.Errorf("§2 tool %q names no route and cites no finding", name)
			}
		}
		fx.Tools = append(fx.Tools, t)
	}

	// §3: the exemption catalogue. Parsed from the headings so the fixture cannot invent one.
	for _, m := range auditHeadingRe.FindAllStringSubmatch(md, -1) {
		id, title := m[1], strings.TrimSpace(m[2])
		kind := ""
		switch {
		case strings.Contains(strings.ToLower(title), "route orphan"):
			kind = "route"
		case strings.Contains(strings.ToLower(title), "tool orphan"):
			kind = "tool"
		default:
			continue // 3.4 and friends are findings, not exemptions
		}
		subject := ""
		if s := auditSubjectRe.FindStringSubmatch(title); s != nil {
			subject = s[1]
		}
		fx.Exemptions = append(fx.Exemptions, auditRule{ID: id, Kind: kind, Subject: subject, Title: title})
	}
	if len(fx.Exemptions) == 0 {
		return fx, fmt.Errorf("§3 has no 'route orphan' or 'tool orphan' headings; the exemption catalogue is empty")
	}

	sort.Slice(fx.Routes, func(i, j int) bool {
		if fx.Routes[i].Path != fx.Routes[j].Path {
			return fx.Routes[i].Path < fx.Routes[j].Path
		}
		return fx.Routes[i].Method < fx.Routes[j].Method
	})
	sort.Slice(fx.Tools, func(i, j int) bool { return fx.Tools[i].Name < fx.Tools[j].Name })
	sort.Slice(fx.Exemptions, func(i, j int) bool { return fx.Exemptions[i].ID < fx.Exemptions[j].ID })
	return fx, nil
}

// mdTableRows returns the data rows of the markdown table whose header line starts with header.
func mdTableRows(md, header string) [][]string {
	lines := strings.Split(md, "\n")
	start := -1
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), header) {
			start = i
			break
		}
	}
	if start < 0 {
		return nil
	}
	var out [][]string
	for i := start + 2; i < len(lines); i++ { // header, then the dashes
		ln := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(ln, "|") {
			break
		}
		var cells []string
		for _, c := range strings.Split(strings.Trim(ln, "|"), "|") {
			cells = append(cells, strings.TrimSpace(c))
		}
		out = append(out, cells)
	}
	return out
}

// mdToolName reads an "MCP tool" cell: a backticked dotted name, or nothing.
func mdToolName(cell string) string {
	v := mdUnquote(cell)
	if v == "" || strings.EqualFold(v, "none") || !strings.Contains(v, ".") {
		return ""
	}
	return v
}

// mdUnquote strips the markdown a cell carries.
func mdUnquote(cell string) string {
	c := strings.NewReplacer("`", "", "**", "", "*", "", "—", "", "\u2014", "").Replace(cell)
	return strings.TrimSpace(c)
}

func firstAuditCite(cell string) string {
	if m := auditCiteRe.FindStringSubmatch(cell); m != nil {
		return m[1]
	}
	return ""
}
