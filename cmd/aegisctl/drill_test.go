package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The drill starts daemons, so it lives behind its own make target and never inside the test
// suite. That arrangement is easy to lose in a refactor: someone adds `go test`-driven coverage
// of the drill, or deletes the target as "unused", and nothing complains. This test is the
// complaint. It reads the Makefile and asserts the arrangement, and it never runs the drill.
func TestDrillIsAMakeTargetOutsideTheGate(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	mk := string(body)

	target := regexp.MustCompile(`(?m)^drill:.*## (.+)$`).FindStringSubmatch(mk)
	if target == nil {
		t.Fatal("Makefile has no `drill:` target with a `##` help comment; `make help` would not list it")
	}
	if !strings.Contains(target[1], "drill") {
		t.Fatalf("drill target help text %q does not describe the drill", target[1])
	}

	// The recipe must invoke the shipped binary rather than a private script, so what the
	// drill proves is what an operator can run.
	recipe := recipeFor(mk, "drill")
	if !strings.Contains(recipe, "aegisctl drill") {
		t.Fatalf("drill recipe does not invoke aegisctl drill:\n%s", recipe)
	}

	// And it must not be reachable from the gate: a drill that spawns daemons inside
	// `go test ./...` is the one thing this split exists to prevent.
	gate := recipeFor(mk, "gate")
	if strings.Contains(gate, "drill") {
		t.Fatalf("gate recipe invokes the drill:\n%s", gate)
	}
	phony := regexp.MustCompile(`(?m)^\.PHONY:.*\bdrill\b`).MatchString(mk)
	if !phony {
		t.Fatal("drill is not listed in .PHONY")
	}
}

// A run that names no --state-dir gets a directory under TMPDIR, and every failed drill used
// to leave one behind — host disk that survives the run and nobody owns. The drill created
// it, so the drill removes it, and it says so; on this branch every run fails criterion 1, so
// this is the path every invocation takes.
func TestDrillRemovesTheStateDirectoryItCreated(t *testing.T) {
	var out bytes.Buffer
	d, err := newDrill(drillOptions{}, &out)
	if err != nil {
		t.Fatalf("newDrill: %v", err)
	}
	state := d.stateDir
	var failed = errors.New("criterion 1 did not pass")
	d.teardown(&failed)

	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("implicit state directory %s survived teardown (stat err %v)", state, err)
	}
	want := "drill: teardown: removed " + state + " (state directory created by this run)"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("teardown did not report the removal of %s:\n%s", state, out.String())
	}
}

// --state-dir names the operator's own directory, and a failed run keeps its run directory
// there: that is the only copy of the logs. Removing it would delete the diagnosis the
// operator asked for.
func TestDrillKeepsTheStateDirectoryTheOperatorNamed(t *testing.T) {
	state := t.TempDir()
	var out bytes.Buffer
	d, err := newDrill(drillOptions{stateDir: state}, &out)
	if err != nil {
		t.Fatalf("newDrill: %v", err)
	}
	var failed = errors.New("criterion 1 did not pass")
	d.teardown(&failed)

	if _, err := os.Stat(state); err != nil {
		t.Fatalf("operator-named state directory %s was removed: %v", state, err)
	}
	runs, err := filepath.Glob(filepath.Join(state, "run-*"))
	if err != nil || len(runs) != 1 {
		t.Fatalf("want one kept run directory under %s, got %v (err %v)", state, runs, err)
	}
	if !strings.Contains(out.String(), "drill: teardown: kept "+runs[0]) {
		t.Fatalf("teardown did not report the kept run directory:\n%s", out.String())
	}
}

// A drill run must not leave its temp root behind. The leak was in the recipe, not in the
// drill: the temp root it created with `mktemp -d` landed in TMPDIR, which the builder image
// points at /go/cache/tmp — inside the persistent aegis-dns-gocache volume, so `--rm` did not
// discard it and every run left its binaries behind. The recipe must remove that root itself,
// on every exit path.
func TestDrillRecipeRemovesItsTempRoot(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	recipe := recipeFor(string(body), "drill")
	if !strings.Contains(recipe, "mktemp -d") {
		t.Fatalf("drill recipe does not create a temp root with mktemp -d:\n%s", recipe)
	}
	if !strings.Contains(recipe, "trap") || !strings.Contains(recipe, "rm -rf") {
		t.Fatalf("drill recipe does not trap and remove its temp root:\n%s", recipe)
	}
	if !strings.Contains(recipe, "EXIT") {
		t.Fatalf("drill recipe's cleanup trap does not run on EXIT (a failed drill would leak):\n%s", recipe)
	}
	// The escape hatch has to be explicit and named, or "keeps nothing" is a claim with no
	// way to keep anything when you actually want to look at a run.
	if !strings.Contains(recipe, "DRILL_KEEP") {
		t.Fatalf("drill recipe has no DRILL_KEEP debug switch:\n%s", recipe)
	}
}

// The recipe's cleanup trap is the only thing that decides whether a run's temp root survives,
// and `1` is the only value that may keep it. `[ -n "$DRILL_KEEP" ]` made every non-empty value
// true, so `DRILL_KEEP=0` kept the root: the "off" value turned the switch on, which is how an
// operator fills the volume while believing the debug switch is off. This test reads the trap
// out of the recipe and runs it under sh with the switch unset, 0 and 1, rather than restating
// the condition here — a copy of the condition would agree with this comment and disagree with
// the recipe, which is the shape the bug had.
func TestDrillKeepIsOnOnlyForOne(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	trap := drillTrapBody(t, recipeFor(string(body), "drill"))
	trapPath := filepath.Join(t.TempDir(), "trap.sh")
	if err := os.WriteFile(trapPath, []byte(trap), 0o600); err != nil {
		t.Fatalf("write trap: %v", err)
	}

	for _, tc := range []struct {
		name string
		set  string // the shell line that sets DRILL_KEEP, empty to leave it unset
		want bool   // want the temp root kept
	}{
		{"unset", "", false},
		{"zero", "DRILL_KEEP=0", false},
		{"one", "DRILL_KEEP=1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "root")
			if err := os.MkdirAll(root, 0o755); err != nil {
				t.Fatalf("mkdir root: %v", err)
			}
			script := "d='" + root + "'\n" + tc.set + "\n" + `trap "$(cat '` + trapPath + `')" EXIT` + "\ntrue\n"
			cmd := exec.Command("sh", "-c", script)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run the recipe's trap: %v\n%s", err, out)
			}
			_, statErr := os.Stat(root)
			if kept := statErr == nil; kept != tc.want {
				t.Fatalf("temp root kept=%v with %q, want kept=%v; the recipe trap said:\n%s",
					kept, tc.set, tc.want, out)
			}
		})
	}
}

// drillTrapBody returns the shell program the drill recipe's EXIT trap runs: the text between
// `trap "` and `" EXIT`, with make's `$$` and the shell's double-quote escaping undone.
func drillTrapBody(t *testing.T, recipe string) string {
	t.Helper()
	const open, close = `trap "`, `" EXIT`
	start := strings.Index(recipe, open)
	if start < 0 {
		t.Fatalf("drill recipe has no `trap \"...\" EXIT` cleanup:\n%s", recipe)
	}
	start += len(open)
	end := strings.Index(recipe[start:], close)
	if end < 0 {
		t.Fatalf("drill recipe's trap is not closed by `%s`:\n%s", close, recipe)
	}
	trap := recipe[start : start+end]
	trap = strings.ReplaceAll(trap, "$$", "$")
	trap = strings.ReplaceAll(trap, `\"`, `"`)
	trap = strings.ReplaceAll(trap, `\$`, "$")
	return trap
}

// recipeFor returns the tab-indented recipe lines of one target.
func recipeFor(mk, name string) string {
	lines := strings.Split(mk, "\n")
	var out []string
	in := false
	for _, line := range lines {
		if strings.HasPrefix(line, name+":") {
			in = true
			continue
		}
		if !in {
			continue
		}
		if !strings.HasPrefix(line, "\t") {
			break
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
