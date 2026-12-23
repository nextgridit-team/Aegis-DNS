// The dashboard, read from the service layer it was built on.
//
// The web package's own tests drive the page through fakes, because that package declares the
// three interfaces it needs and nothing in it may reach into storage. That is the right shape for
// a unit test and the wrong shape for the claim: a fake proves the page renders the object handed
// to it, not that the object the service layer produces reaches the page. Nothing in the suite
// spanned that gap, so the first regression in the wiring — a route that never registers, a
// principal without the read scope, a template field that no longer matches the type it is fed —
// would have been found by an operator reading an empty page.
//
// This test stands the real binary up, hands it records over the query-log socket the product
// ships for exactly that, and then reads the same figures two ways: from the page a browser would
// load, and from the REST endpoint an agent would call. The page is also read with its script
// removed, because that is the reading the page promises and only a real render can show it.
//
// The records are written as the wire's documented JSON rather than through the product's own
// type, so this file reaches no further into the tree than the socket path and the report formats
// the other acceptance proofs already read.
package acceptance

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/unixgram"
)

// aegisd: msg="aegisd dashboard" addr=127.0.0.1:41238
//
// A fourth report format beside the three in listener_address_test.go: the dashboard's line names
// the address it bound, and the test learns it the way an operator reads it out of the log.
var dashServing = regexp.MustCompile(`msg"?[=:]"?aegisd dashboard"?.*?\baddr"?[=:]"?([0-9.]+:[0-9]+)`)

// firstLines keeps a failure readable when the body is a whole HTML document.
func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// figure pulls one number out of the page's list of totals. The value is read from the markup
// rather than from the struct behind it, so a page that stops printing it fails here.
func figure(t *testing.T, page, label string) int64 {
	t.Helper()
	// The percentage figure carries its sign inside the strong element, and the rest do not, so the
	// pattern takes an optional sign and the caller's comparison decides what the number means.
	re := regexp.MustCompile(`<strong>([0-9][0-9,]*(?:\.[0-9]+)?%?)</strong><span>` + regexp.QuoteMeta(label) + `</span>`)
	m := re.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("the page carries no %q figure: %s", label, firstLines(page, 12))
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(strings.ReplaceAll(m[1], ",", ""), "%"), 10, 64)
	if err != nil {
		t.Fatalf("figure %q = %q, which is not a whole number: %v", label, m[1], err)
	}
	return n
}

// figureText is the figure as printed, for the one value the page renders with a decimal.
func figureText(t *testing.T, page, label string) string {
	t.Helper()
	re := regexp.MustCompile(`<strong>([0-9][0-9,]*(?:\.[0-9]+)?%?)</strong><span>` + regexp.QuoteMeta(label) + `</span>`)
	m := re.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("the page carries no %q figure: %s", label, firstLines(page, 12))
	}
	return m[1]
}

// scriptElement is a browser with scripting disabled, as far as this page is concerned. The strip
// is deliberately crude — the page carries one script element, in the head — because the point is
// what SURVIVES, not a parse of the document.
var scriptElement = regexp.MustCompile(`(?s)<script.*?</script>`)

// sendRecords hands records to the query-log socket, the way the resolver does. The socket is the
// product's own transport, so this is not a back door into storage: it is the documented ingress a
// second process uses, driven from the outside.
func sendRecords(t *testing.T, socketPath string, records []map[string]any) {
	t.Helper()
	conn, err := net.Dial("unixgram", socketPath)
	if err != nil {
		t.Fatalf("dial the query-log socket: %v", err)
	}
	defer func() { _ = conn.Close() }()
	for _, rec := range records {
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal record: %v", err)
		}
		b = append(b, '\n')
		if _, err := conn.Write(b); err != nil {
			t.Fatalf("send record: %v", err)
		}
		// The receiver reads one datagram at a time. A tight loop over a small buffer is how a test
		// produces a drop it did not intend, and a drop is a telemetry figure this page shows.
		time.Sleep(time.Millisecond)
	}
}

// TestDashboardPageShowsTheServicesOwnFigures is the seam between the read-only page and the
// service layer behind it, proved with the real binary.
//
// The claim: an operator who opens the page sees the numbers the service layer computes — not a
// cached copy, not a second query with its own window — and sees them without a script running.
// The figures are compared against `/api/v1/stats`, which reaches the same service call the page
// is rendered from, so agreement is the wiring rather than two implementations that happen to
// match.
func TestDashboardPageShowsTheServicesOwnFigures(t *testing.T) {
	if testing.Short() {
		t.Skip("acceptance proof starts a real daemon; skipped in -short")
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	aegisD := buildBinary(t, bin, "aegisd")

	snapDir := filepath.Join(dir, "snap")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}
	qlDir := socketDirFor(t, "aegisql", "q.sock", unixgram.PathFits)
	socketPath := filepath.Join(qlDir, "q.sock")

	// No address is chosen here: both listeners bind port 0 and report what they took, so the test
	// learns two addresses from two lines rather than inventing either.
	mgmt := start(t, "aegisd", aegisD,
		"-addr", childListenAddr,
		"-web-addr", childListenAddr,
		"-db", filepath.Join(dir, "aegis.db"),
		"-snapshot-dir", snapDir,
		"-token-pepper", "dashboard-pepper",
		"-log-level", "info",
		"-query-log-socket", socketPath)

	mgmtBase := "http://" + waitReportedAddr(t, mgmt, "the management plane", mgmtServing, 1, 25*time.Second)[0]
	dashBase := "http://" + waitReportedAddr(t, mgmt, "the dashboard", dashServing, 1, 25*time.Second)[0]
	waitFor(t, "the management plane's health endpoint", 25*time.Second, func() bool {
		return reachable(mgmtBase + "/healthz")
	})
	// The dashboard's line arrives before its handler is mounted — the listener binds first — so
	// the page is polled. The last answer is kept, because "it never rendered" is a claim an
	// operator would meet as a status code, and a test that only says the wait expired hides it.
	lastStatus, lastBody := 0, ""
	deadline := time.Now().Add(10 * time.Second)
	for {
		r := call(t, "GET", dashBase+"/", "", nil)
		lastStatus, lastBody = r.status, firstLines(string(r.body), 3)
		if r.status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the dashboard did not render within 10s: its last answer was %d\n%s", lastStatus, lastBody)
		}
		time.Sleep(50 * time.Millisecond)
	}

	boot := call(t, "POST", mgmtBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "dashboard-agent",
		"scopes":   []string{"read", "admin"},
	})
	if boot.status != http.StatusCreated {
		t.Fatalf("bootstrap token: status %d, want 201: %s", boot.status, boot.body)
	}
	token, _ := boot.json(t)["secret"].(string)
	if token == "" {
		t.Fatalf("bootstrap response carried no credential: %s", boot.body)
	}

	// A policy, so the page's second table has a row that came from the service layer.
	const policyName = "acceptance-block-the-ad-exchange"
	create := call(t, "POST", mgmtBase+"/api/v1/policies", token, map[string]any{
		"name":     policyName,
		"mode":     "enforce",
		"priority": 10,
		"rules": []map[string]any{{
			"pattern": "ads.synthetic.test",
			"match":   "subdomains",
			"action":  "nxdomain",
		}},
	})
	if create.status != http.StatusCreated && create.status != http.StatusOK {
		t.Fatalf("create policy: status %d: %s", create.status, create.body)
	}

	// Real records: 60 blocked queries on one name, 40 allowed on another with a quarter of them
	// served from cache, so every figure on the page has a value that came from something done.
	const blockedName = "ads.synthetic.test."
	const allowedName = "news.synthetic.test."
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var records []map[string]any
	for i := 0; i < 60; i++ {
		records = append(records, map[string]any{
			"at": now, "client_ip": "192.0.2.10", "name": blockedName, "qtype": 1, "qclass": 1,
			"protocol": "udp", "rcode": 3, "action": "nxdomain", "rule_id": "acceptance", "generation": 1,
		})
	}
	for i := 0; i < 40; i++ {
		records = append(records, map[string]any{
			"at": now, "client_ip": "192.0.2.10", "name": allowedName, "qtype": 1, "qclass": 1,
			"protocol": "udp", "rcode": 0, "action": "allow", "generation": 1,
			"from_cache": i%4 == 0,
		})
	}
	sendRecords(t, socketPath, records)

	// The reader drains in batches, so the figures land a beat after the datagrams. Waiting on the
	// REST endpoint rather than on the page keeps the readiness probe out of the assertion: the
	// page is read once, after the service already agrees the records are in.
	var stats map[string]any
	waitFor(t, "the service to count 100 queries and 60 blocked", 25*time.Second, func() bool {
		r := call(t, "GET", mgmtBase+"/api/v1/stats", token, nil)
		if r.status != http.StatusOK {
			return false
		}
		stats = r.json(t)
		total, _ := stats["total"].(float64)
		blocked, _ := stats["blocked"].(float64)
		return total == 100 && blocked == 60
	})

	page := call(t, "GET", dashBase+"/", "", nil)
	if page.status != http.StatusOK {
		t.Fatalf("the page: status %d, want 200 without a credential: %s", page.status, firstLines(string(page.body), 5))
	}
	body := string(page.body)

	// 1. THE FIGURES ARE THE SERVICE'S. Read out of the markup, compared with the REST endpoint.
	wantTotal, _ := stats["total"].(float64)
	wantBlocked, _ := stats["blocked"].(float64)
	if got := figure(t, body, "queries"); got != int64(wantTotal) {
		t.Fatalf("the page shows %d queries; /api/v1/stats reports %.0f", got, wantTotal)
	}
	if got := figure(t, body, "blocked"); got != int64(wantBlocked) {
		t.Fatalf("the page shows %d blocked; /api/v1/stats reports %.0f", got, wantBlocked)
	}

	// The two figures a value comparison alone would miss: the cache percentage carries a decimal
	// and the drop counter is the one number no record in this run should raise, so both are held
	// against the service's own answer rather than read as decoration.
	if got, want := figureText(t, body, "cache hits"), strconv.FormatFloat(stats["cache_hit_pct"].(float64), 'f', 1, 64)+"%"; got != want {
		t.Fatalf("the page shows %s cache hits; /api/v1/stats reports %s", got, want)
	}
	if got, want := figure(t, body, "telemetry dropped"), int64(stats["dropped"].(float64)); got != want {
		t.Fatalf("the page shows %d telemetry dropped; /api/v1/stats reports %d", got, want)
	}

	// The window the figures cover is a claim the page states in prose, so it is read from that
	// prose: a page that asked for its own window would print a different number than the service
	// answered with, which a comparison of totals cannot see.
	wantWindow := int64(stats["window_seconds"].(float64))
	if !strings.Contains(body, fmt.Sprintf("Figures cover the last %d seconds", wantWindow)) {
		t.Fatalf("the page does not state a %d-second window: %s", wantWindow, firstLines(body, 4))
	}

	// 2. THE TABLES CARRY THE ROWS THE SERVICE PRODUCED, not just their captions — and they are
	// still tables: three captions over three tables (blocked names, policies, open findings),
	// so a page that kept its rows and lost the frame around them is not read as complete.
	if got := strings.Count(body, "<table"); got != 3 {
		t.Fatalf("the page has %d tables, want the blocked-name, policy and open-findings tables", got)
	}
	if got := strings.Count(body, "<caption"); got != 3 {
		t.Fatalf("the page has %d table captions, want three", got)
	}
	if !strings.Contains(body, blockedName) {
		t.Fatalf("the page does not name %s, the name it counted 60 blocked queries for", blockedName)
	}
	if !strings.Contains(body, policyName) {
		t.Fatalf("the page does not carry the policy %q the service layer holds", policyName)
	}

	// 3. WITHOUT A SCRIPT, THE SAME READING. The live list stops and says so; everything else is
	// still there, which is what the page promises a reader whose browser runs no script.
	scriptless := scriptElement.ReplaceAllString(body, "")
	if strings.Contains(scriptless, "<script") {
		t.Fatalf("a script element survived the strip; the scriptless reading was not proved")
	}
	if !strings.Contains(scriptless, "Live events need scripting") {
		t.Fatalf("the scriptless page does not say what the missing list was")
	}
	if got := figure(t, scriptless, "queries"); got != int64(wantTotal) {
		t.Fatalf("the scriptless page shows %d queries, want %.0f", got, wantTotal)
	}
	if got := figure(t, scriptless, "blocked"); got != int64(wantBlocked) {
		t.Fatalf("the scriptless page shows %d blocked, want %.0f", got, wantBlocked)
	}
	if !strings.Contains(scriptless, blockedName) || !strings.Contains(scriptless, policyName) {
		t.Fatalf("the scriptless page dropped a table row that the service layer supplied")
	}
	if !strings.Contains(scriptless, "No finding is open") {
		t.Fatalf("the scriptless page dropped the open-findings table's empty state")
	}
	for _, control := range []string{"<form", "<input", "<button", "<select", "<textarea"} {
		if strings.Contains(scriptless, control) {
			t.Fatalf("the page grew %s; a control must be labelled and reachable from a keyboard", control)
		}
	}

	recordProof(t, "dashboard: page read from the service layer -> %.0f queries, %.0f blocked, %s in the blocked-name table, policy %q listed, and the same figures with the script removed",
		wantTotal, wantBlocked, blockedName, policyName)

	// 4. THE FIGURES FOLLOW THE DATA. Every assertion above compares the page with the service at
	// one instant, which a page printing a constant would also survive. Ten more blocked queries
	// are sent, and the page is read again: the numbers have to move with the records.
	var more []map[string]any
	for i := 0; i < 10; i++ {
		more = append(more, map[string]any{
			"at": time.Now().UTC().Format(time.RFC3339Nano), "client_ip": "192.0.2.10", "name": blockedName,
			"qtype": 1, "qclass": 1, "protocol": "udp", "rcode": 3, "action": "nxdomain",
			"rule_id": "acceptance", "generation": 1,
		})
	}
	sendRecords(t, socketPath, more)
	waitFor(t, "the service to count the ten later queries", 25*time.Second, func() bool {
		r := call(t, "GET", mgmtBase+"/api/v1/stats", token, nil)
		if r.status != http.StatusOK {
			return false
		}
		s := r.json(t)
		total, _ := s["total"].(float64)
		blocked, _ := s["blocked"].(float64)
		return total == 110 && blocked == 70
	})
	later := call(t, "GET", dashBase+"/", "", nil)
	if later.status != http.StatusOK {
		t.Fatalf("the page after ten more records: status %d", later.status)
	}
	if got := figure(t, string(later.body), "blocked"); got != 70 {
		t.Fatalf("the page shows %d blocked after ten more blocked queries; want 70", got)
	}
	if got := figure(t, string(later.body), "queries"); got != 110 {
		t.Fatalf("the page shows %d queries after ten more; want 110", got)
	}
	recordProof(t, "dashboard: the same page after ten later blocked queries -> 110 queries, 70 blocked, so the figures are read per request and not printed from a constant")
}
