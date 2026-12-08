package acceptance

// The harness never chooses a port for a child process.
//
// Every child in these tests binds 127.0.0.1:0 and reports the address it actually bound; the
// test reads that line back and dials it. Choosing the number first — bind a :0 socket, close
// it, hand the number to the child — is a time-of-check/time-of-use bug with two independent
// ways to lose. TCP and UDP number their ports separately, so a port free for a TCP probe can
// already be held for UDP by a sibling test in this module; and even a same-transport number can
// be taken in the gap between the probe's close and the child's bind. Neither is fixable by
// probing more carefully, so nothing here probes: the kernel picks the port at bind time, by the
// process that binds it, and the address comes back in that process's own log — which is also
// where an operator reads it.
//
// This file holds the address the tests hand a child, the parser that reads the report back,
// and the guards that fail if either is changed back into a hand-picked port.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// childHost is the interface every child binds: loopback, never every interface.
const childHost = "127.0.0.1"

// childListenAddr is the only address these tests hand a child. The port is 0: the child's own
// bind chooses it and the child reports what it got. A caller that needs a number to dial asks
// the child (waitReportedAddr); it must never derive one from this string.
const childListenAddr = childHost + ":0"

// The three report formats. Each is the child's own line, in both log formats the two binaries
// can be configured to write: slog's text handler prints listeners=[a b] and quotes a value that
// contains a space, the JSON handler prints "listeners":"[a b]".
var (
	// aegis-dns: msg=serving ... listeners=[127.0.0.1:41234 127.0.0.1:41235]
	servingListeners = regexp.MustCompile(`msg"?[=:]"?serving"?.*?listeners"?[=:]"?\[([^\]]*)\]`)
	// aegisd: msg="aegisd serving" ... addr=127.0.0.1:41236
	mgmtServing = regexp.MustCompile(`msg"?[=:]"?aegisd serving"?.*?\baddr"?[=:]"?([0-9.]+:[0-9]+)`)
	// the fixture upstream: stub upstream on 127.0.0.1:41237
	stubServing = regexp.MustCompile(`stub upstream on ([0-9.]+:[0-9]+)`)
)

// reportedAddrs returns the addresses of the child's report, in the order the report lists them.
//
// The contract is one report, not the first report. A child whose log carries a second serving
// line — a restarted listener, a retried pair — has told the reader that the first address may
// already be stale, and neither "first" nor "last" is safe to choose silently: the first can be
// dead by the time the caller dials, the last can be a line another goroutine wrote while this
// one was reading. So two matching lines that name DIFFERENT addresses are refused, and the
// error quotes both. Two lines naming the SAME addresses are one report written twice, and are
// accepted. want is the number the caller's config declares: a line listing a different number
// is an error rather than a list to pick from, because picking is the thing this harness no
// longer does. An address with port 0 is an error too — a child that echoed its configuration
// instead of its bind has told the caller nothing.
func reportedAddrs(output string, re *regexp.Regexp, want int) ([]string, error) {
	matches := re.FindAllStringSubmatch(output, -1)
	if len(matches) == 0 {
		return nil, fmt.Errorf("no line matching %s yet", re)
	}
	var first []string
	var firstLine string
	for _, m := range matches {
		addrs, err := parseReportedLine(m[1], want)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first, firstLine = addrs, strings.TrimSpace(m[0])
			continue
		}
		if strings.Join(addrs, " ") != strings.Join(first, " ") {
			return nil, fmt.Errorf("the log carries two different reports — %q and %q — so the first may be stale; "+
				"refusing to choose between them", firstLine, strings.TrimSpace(m[0]))
		}
	}
	return first, nil
}

// parseReportedLine validates the listener list one report line carries: exactly want entries,
// each host:port on childHost with a non-zero port.
func parseReportedLine(inside string, want int) ([]string, error) {
	fields := strings.Fields(inside)
	if len(fields) != want {
		return nil, fmt.Errorf("the report lists %d listener(s) %v, want the %d this config declares", len(fields), fields, want)
	}
	for _, f := range fields {
		host, port, err := net.SplitHostPort(f)
		if err != nil {
			return nil, fmt.Errorf("the reported listener is not host:port: %q: %w", f, err)
		}
		if n, err := strconv.Atoi(port); err != nil || n == 0 {
			return nil, fmt.Errorf("the reported listener %q carries no bound port: the child echoed its configuration rather than the address it bound", f)
		}
		if host != childHost {
			return nil, fmt.Errorf("the reported listener %q is not on %s", f, childHost)
		}
	}
	return fields, nil
}

// waitReportedAddr waits for a child to report the addresses it bound and returns them. It reads
// the child's log, so it says "not yet" for the first few milliseconds rather than failing.
func waitReportedAddr(t *testing.T, p *process, what string, re *regexp.Regexp, want int, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		addrs, err := reportedAddrs(p.output(), re, want)
		if err == nil {
			return addrs
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s to report %d bound address(es): %v\n---- %s output ----\n%s",
		timeout, what, want, lastErr, p.name, p.output())
	return nil
}

// TestFixtureUpstreamReportsOneCause pins the one-cause rule at the operator's surface, the
// message on stderr. The fixture used to wrap net's own *net.OpError in a second
// "listen udp <addr>:", so a taken port read as
//
//	listen udp 127.0.0.1:N: listen udp 127.0.0.1:N: bind: address already in use
//
// — one cause, said twice. The error is now returned unwrapped and the caller supplies the one
// "stub upstream:" prefix, so this counts each token instead of matching a whole line and
// refuses both the doubled prefix and a swallowed cause. It runs the real binary because the
// doubling was in the real stderr, not in a helper the tests could reach another way.
func TestFixtureUpstreamReportsOneCause(t *testing.T) {
	held, err := net.ListenPacket("udp", childListenAddr)
	if err != nil {
		t.Fatalf("hold a udp port for the fixture to collide with: %v", err)
	}
	defer func() { _ = held.Close() }()
	addr := held.LocalAddr().String()

	bin := buildBinary(t, t.TempDir(), "stub-upstream", "proof")
	p := start(t, "stub-upstream-on-a-held-port", bin, "-addr", addr)
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("the fixture exited 0 although %s was already held", addr)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the fixture did not report the taken %s within 10s:\n%s", addr, p.output())
	}
	out := p.output()
	if got := strings.Count(out, "listen udp"); got != 1 {
		t.Errorf("the report names the listen operation %d times, want exactly 1:\n%s", got, out)
	}
	if got := strings.Count(out, "bind:"); got != 1 {
		t.Errorf("the report names the failing syscall %d times, want exactly 1:\n%s", got, out)
	}
	if got := strings.Count(out, "address already in use"); got != 1 {
		t.Errorf("the report names the cause %d times, want exactly 1:\n%s", got, out)
	}
	if !strings.Contains(out, addr) {
		t.Errorf("the report does not name the address %s it failed to bind:\n%s", addr, out)
	}
}

// ---------------------------------------------------------------------------------------------
// guards

// TestChildListenAddressChoosesNoPort: the address handed to every child must leave the port to
// the child. This fails the moment the harness goes back to handing a child a number it picked.
func TestChildListenAddressChoosesNoPort(t *testing.T) {
	host, port, err := net.SplitHostPort(childListenAddr)
	if err != nil {
		t.Fatalf("childListenAddr %q is not host:port: %v", childListenAddr, err)
	}
	if host != childHost {
		t.Fatalf("childListenAddr host = %q, want %q: every child in these tests binds loopback", host, childHost)
	}
	if port != "0" {
		t.Fatalf("childListenAddr port = %q, want \"0\": the harness must not choose a port for a child; "+
			"a port probed with net.Listen and then handed over is free for TCP and busy for UDP, "+
			"which is the failure this constant exists to remove", port)
	}
}

// TestReportedAddrsReadsWhatAChildBinds pins the parser against the two log formats the binaries
// write and, more importantly, against the two answers that must be refused: a child that
// echoed a :0 instead of binding, and a report whose listener count does not match the config.
func TestReportedAddrsReadsWhatAChildBinds(t *testing.T) {
	const (
		textServing = `time=2026-01-01T00:00:00Z level=INFO msg=serving instance=x listeners=[127.0.0.1:41234] poll_interval=100ms`
		jsonServing = `{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"serving","listeners":"[127.0.0.1:41234]"}`
		textTwo     = `time=2026-01-01T00:00:00Z level=INFO msg=serving instance=x listeners="[127.0.0.1:41234 127.0.0.1:41235]" poll_interval=100ms`
		jsonTwo     = `{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"serving","listeners":"[127.0.0.1:41234 127.0.0.1:41235]"}`
		unbound     = `{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"serving","listeners":"[127.0.0.1:0]"}`
		mgmtText    = `time=2026-01-01T00:00:00Z level=INFO msg="aegisd serving" addr=127.0.0.1:41236 db=/tmp/a.db`
		mgmtJSON    = `{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"aegisd serving","addr":"127.0.0.1:41236"}`
		stub        = `stub upstream on 127.0.0.1:41237`
		// A restart, or a retried pair, can leave the child's log carrying two serving lines.
		// Both are well-formed; they disagree about the port.
		restarted = textServing + "\n" +
			`time=2026-01-01T00:00:01Z level=INFO msg=serving instance=x listeners=[127.0.0.1:41238] poll_interval=100ms`
		// The same line twice is one report written twice, not two reports.
		repeated = jsonServing + "\n" + jsonServing
	)
	cases := []struct {
		name    string
		output  string
		re      *regexp.Regexp
		want    int
		addrs   []string
		wantErr bool
		errHas  []string // substrings the refusal must name, when wantErr
	}{
		{name: "resolver text, one listener", output: textServing, re: servingListeners, want: 1, addrs: []string{"127.0.0.1:41234"}},
		{name: "resolver JSON, one listener", output: jsonServing, re: servingListeners, want: 1, addrs: []string{"127.0.0.1:41234"}},
		{name: "resolver text, udp and tcp", output: textTwo, re: servingListeners, want: 2, addrs: []string{"127.0.0.1:41234", "127.0.0.1:41235"}},
		{name: "resolver JSON, udp and tcp", output: jsonTwo, re: servingListeners, want: 2, addrs: []string{"127.0.0.1:41234", "127.0.0.1:41235"}},
		{name: "a child that echoed its :0", output: unbound, re: servingListeners, want: 1, wantErr: true},
		{name: "more listeners than the config declares", output: jsonTwo, re: servingListeners, want: 1, wantErr: true},
		{name: "fewer listeners than the config declares", output: textServing, re: servingListeners, want: 2, wantErr: true},
		{name: "no serving line", output: "time=... level=INFO msg=assembled listeners=2", re: servingListeners, want: 1, wantErr: true},
		{name: "management plane text", output: mgmtText, re: mgmtServing, want: 1, addrs: []string{"127.0.0.1:41236"}},
		{name: "management plane JSON", output: mgmtJSON, re: mgmtServing, want: 1, addrs: []string{"127.0.0.1:41236"}},
		{name: "fixture upstream", output: stub, re: stubServing, want: 1, addrs: []string{"127.0.0.1:41237"}},
		{name: "two reports of different addresses are refused, naming both", output: restarted, re: servingListeners, want: 1, wantErr: true,
			errHas: []string{"127.0.0.1:41234", "127.0.0.1:41238"}},
		{name: "the same report twice is one report", output: repeated, re: servingListeners, want: 1, addrs: []string{"127.0.0.1:41234"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addrs, err := reportedAddrs(c.output, c.re, c.want)
			if c.wantErr {
				if err == nil {
					t.Fatalf("accepted %v; it must be refused", addrs)
				}
				for _, want := range c.errHas {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("the refusal does not name %s: %v", want, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("refused a report it should read: %v", err)
			}
			if strings.Join(addrs, " ") != strings.Join(c.addrs, " ") {
				t.Fatalf("addrs = %v, want %v", addrs, c.addrs)
			}
		})
	}
}

// TestNoHelperChoosesAPortForAChild is the structural guard: it fails if a helper of the shape
// this work removed comes back. The shape is recognised by structure, not by name. A function or
// method is refused when it (a) opens a net.Listen/ListenPacket socket on an ephemeral address —
// a ":0" string literal, an identifier whose declaration carries one, or net.JoinHostPort(host,
// "0") — and (b) returns a value that can carry a chosen port back to a caller: int, string, or
// net.Addr. Those are the three types freePort could have returned, and the resolver is that the
// caller then holds a number with no socket behind it.
//
// The scanned set is every directory in this repo that starts an aegis child process:
//
//   - test/acceptance — this harness, which runs the built binaries from a process table;
//   - cmd/aegisctl   — the drill, which starts stub-upstream, aegisd, an MCP sidecar and
//     aegis-dns. It was outside this guard once, and a loopbackPort reservation lived there
//     unseen; that is why the set is a list, not a walk of the test's own directory.
//
// The scan is one level deep per directory, so a helper moved into a new subdirectory is not
// seen until that directory is added here. The rest of the repo execs `git` or `go list` only
// (cmd/contractgen, internal/ingest, internal/storage) and binds nothing, so it is out of scope
// rather than implied clean.
//
// What the guard does NOT recognise, stated because the comment is the contract: a port that
// reaches the caller inside a struct field or pointer (startDelayedUpstream returns one, and is
// legitimate: it does not close the sockets it bound, it serves on them), through an out-parameter
// or a package variable, or a net.TCPAddr{Port: 0} composite passed to net.ListenTCP. A bind-and-
// close helper that returns only an error is also accepted (cmd/aegisctl's checkFree): it hands
// no number to a caller, so it is not this shape, and the drill calls it only on an address that
// was pinned or already reported by a child. A helper reshaped that far has also stopped being a
// freePort-style probe: freePort's whole trick was to close the socket and hand over the number.
// The residue is accepted rather than guessed at, because widening further would refuse the
// in-process stub server this package needs.
func TestNoHelperChoosesAPortForAChild(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate this test file to find the repository root")
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
	scanned := []struct{ label, dir string }{
		{"test/acceptance", filepath.Join(root, "test", "acceptance")},
		{"cmd/aegisctl", filepath.Join(root, "cmd", "aegisctl")},
	}
	labels := make([]string, 0, len(scanned))
	for _, p := range scanned {
		labels = append(labels, p.label)
	}
	scannedNote := "the guard scans " + strings.Join(labels, ", ")
	for _, pkg := range scanned {
		entries, err := os.ReadDir(pkg.dir)
		if err != nil {
			t.Fatalf("read %s (%s): %v", pkg.label, scannedNote, err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") {
				continue
			}
			path := filepath.Join(pkg.dir, name)
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			found, err := portChoosers(path, src)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, f := range found {
				t.Errorf("%s/%s: that is a helper choosing a port for a child, the shape this harness "+
					"removed (%s); %s (see the file comment in listener_address_test.go)",
					pkg.label, name, f, scannedNote)
			}
		}
	}
}

// TestPortChooserGuardRecognisesTheOldShapes is the guard's own test: each shape below is the
// freePort bug, possibly renamed or reshaped, and must be refused. The last case is the legitimate
// in-process server that must keep passing, so the guard is not simply refusing every :0 socket.
func TestPortChooserGuardRecognisesTheOldShapes(t *testing.T) {
	cases := []struct {
		name   string
		src    string
		wantFn string // "" means the source must draw no finding
	}{
		{
			name: "verbatim freePort returns int",
			src: `package acceptance
func freePort(t interface{ Fatal(...any) }) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal("free port: ", err) }
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}`,
			wantFn: "freePort",
		},
		{
			name: "renamed, still a literal :0",
			src: `package acceptance
func sparePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { return 0, err }
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}`,
			wantFn: "sparePort",
		},
		{
			name: "renamed, :0 through a package identifier",
			src: `package acceptance
const anyPort = "127.0.0.1:0"
func reserve() int {
	ln, _ := net.Listen("tcp", anyPort)
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}`,
			wantFn: "reserve",
		},
		{
			name: "renamed, :0 through a local identifier",
			src: `package acceptance
func grabPort() int {
	addr := "127.0.0.1:0"
	ln, _ := net.ListenPacket("udp", addr)
	defer ln.Close()
	return ln.LocalAddr().(*net.UDPAddr).Port
}`,
			wantFn: "grabPort",
		},
		{
			name: "renamed, returns net.Addr",
			src: `package acceptance
func pickAddr() net.Addr {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr()
}`,
			wantFn: "pickAddr",
		},
		{
			name: "renamed, returns the address as a string",
			src: `package acceptance
func pickString() string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr().String()
}`,
			wantFn: "pickString",
		},
		{
			name: "renamed, :0 through net.JoinHostPort",
			src: `package acceptance
func joinPort() int {
	ln, _ := net.Listen("tcp", net.JoinHostPort("127.0.0.1", "0"))
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}`,
			wantFn: "joinPort",
		},
		{
			name: "a method, not a free function",
			src: `package acceptance
type chooser struct{}
func (chooser) port() int {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}`,
			wantFn: "port",
		},
		{
			name: "legitimate: an in-process server keeps its sockets and returns the server",
			src: `package acceptance
func startStub(delay int) *delayedUpstream {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ln, _ := net.Listen("tcp", pc.LocalAddr().String())
	return &delayedUpstream{ln: ln, pc: pc}
}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			found, err := portChoosers("injected.go", []byte(c.src))
			if err != nil {
				t.Fatalf("parse the injected source: %v", err)
			}
			if c.wantFn == "" {
				if len(found) != 0 {
					t.Fatalf("refused a shape that must pass: %v", found)
				}
				return
			}
			if len(found) == 0 {
				t.Fatal("the guard accepted a port-choosing helper; it must refuse it")
			}
			if !strings.Contains(strings.Join(found, "\n"), c.wantFn) {
				t.Fatalf("refused something, but not %s: %v", c.wantFn, found)
			}
		})
	}
}

// portChoosers parses one file of this package and returns a description of every function or
// method that opens an ephemeral socket and returns a port-carrying value.
func portChoosers(name string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		return nil, err
	}
	pkgEph := packageEphemeralNames(file)
	var found []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || !returnsPort(fn.Type) {
			continue
		}
		local := localEphemeralNames(fn.Body, pkgEph)
		if !opensEphemeralSocket(fn.Body, local, pkgEph) {
			continue
		}
		found = append(found, fmt.Sprintf("%s (%s) opens a :0 socket and returns a port-carrying value",
			fset.Position(fn.Pos()), fn.Name.Name))
	}
	return found, nil
}

// returnsPort reports whether fn's results include a type that can carry a chosen port to the
// caller: int, string, or net.Addr. An error alongside one of those does not hide it.
func returnsPort(ft *ast.FuncType) bool {
	if ft.Results == nil {
		return false
	}
	for _, f := range ft.Results.List {
		switch t := f.Type.(type) {
		case *ast.Ident:
			if t.Name == "int" || t.Name == "string" {
				return true
			}
		case *ast.SelectorExpr:
			if pkg, ok := t.X.(*ast.Ident); ok && pkg.Name == "net" && t.Sel.Name == "Addr" {
				return true
			}
		}
	}
	return false
}

// packageEphemeralNames collects the package-level const and var identifiers whose declaration
// resolves to an ephemeral address, so `net.Listen("tcp", anyPort)` is seen even when the ":0"
// sits in a declaration elsewhere in the file.
func packageEphemeralNames(file *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, n := range vs.Names {
				var v ast.Expr
				switch {
				case i < len(vs.Values):
					v = vs.Values[i]
				case len(vs.Values) == 1:
					v = vs.Values[0]
				}
				if v != nil && containsEphemeral(v, names, nil) {
					names[n.Name] = true
				}
			}
		}
	}
	return names
}

// localEphemeralNames collects the identifiers declared inside fn's body whose value resolves to
// an ephemeral address. Two passes so `a := b; b := "...:0"` is resolved as well as the reverse.
func localEphemeralNames(body *ast.BlockStmt, pkg map[string]bool) map[string]bool {
	local := map[string]bool{}
	pass := func() {
		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
					return true
				}
				for i, lhs := range x.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok || i >= len(x.Rhs) {
						continue
					}
					if containsEphemeral(x.Rhs[i], pkg, local) {
						local[id.Name] = true
					}
				}
			case *ast.DeclStmt:
				gd, ok := x.Decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.VAR {
					return true
				}
				for _, spec := range gd.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if i < len(vs.Values) && containsEphemeral(vs.Values[i], pkg, local) {
							local[name.Name] = true
						}
					}
				}
			}
			return true
		})
	}
	pass()
	pass()
	return local
}

// containsEphemeral reports whether e resolves to an address with port 0: a string literal
// carrying ":0", an identifier declared to hold one, or net.JoinHostPort(host, "0").
func containsEphemeral(e ast.Expr, pkg, local map[string]bool) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING && strings.Contains(x.Value, ":0")
	case *ast.Ident:
		return pkg[x.Name] || local[x.Name]
	case *ast.BinaryExpr:
		return containsEphemeral(x.X, pkg, local) || containsEphemeral(x.Y, pkg, local)
	case *ast.ParenExpr:
		return containsEphemeral(x.X, pkg, local)
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			if pkgID, ok := sel.X.(*ast.Ident); ok && pkgID.Name == "net" && sel.Sel.Name == "JoinHostPort" {
				for _, arg := range x.Args[1:] {
					if lit, ok := arg.(*ast.BasicLit); ok && lit.Value == `"0"` {
						return true
					}
				}
			}
		}
	}
	return false
}

// opensEphemeralSocket reports whether body calls a net.Listen* constructor on an ephemeral
// address.
func opensEphemeralSocket(body *ast.BlockStmt, local, pkg map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return !found
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkgID, ok := sel.X.(*ast.Ident); !ok || pkgID.Name != "net" || !strings.HasPrefix(sel.Sel.Name, "Listen") {
			return true
		}
		for _, arg := range call.Args {
			if containsEphemeral(arg, pkg, local) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}
