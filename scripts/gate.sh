#!/bin/sh
# The gate (ADR-0009). Runs inside the pinned builder image, one invocation.
#
# Usage: scripts/gate.sh          (invoked by `make gate`; the repo is /src)
#
# Order is cheapest-first so a formatting error does not cost a race-detector run,
# but every step is mandatory: a skipped step is a gate that reports green while
# grading nothing, which is the exact failure this ADR exists to remove.
set -eu

cd "${GATE_WORKDIR:-/src}"

step() { printf '\n=== %s ===\n' "$1"; }

# A failure that leaves only scrollback is not diagnosable: a race one run in twenty needs its stack,
# not a memory of one. Each step's full output is kept in a file under $GATE_LOG (default
# <repo>/.gate, gitignored) and the failing step prints the path, so the evidence outlives the run
# and the container.
# The two long steps (test, lint) keep their output. The short ones fail in seconds with their
# message already on screen, so wrapping them would only add files nobody opens.
GATE_LOG="${GATE_LOG:-$(pwd)/.gate}"
# Cleared first: a step skipped by an earlier failure would otherwise leave its PREVIOUS log beside
# this run's fresh ones, and a stale green log beside a red gate is the worst of both.
rm -rf "$GATE_LOG"
mkdir -p "$GATE_LOG"

# Provenance. A stack with no tree attached is a memory with more words, so every log carries the
# run it came from on its first line, and the whole header is kept in environment.log. `rev-parse
# HEAD` names the commit; the tree hash is the stronger name, because an amended or rebuilt commit
# cannot masquerade as the one that ran. `dirty=` is a count plus a short hash of the porcelain
# output, so two different three-file dirty states are different fingerprints rather than the same
# number. `container=` is the hostname inside the builder image - it identifies the container, not
# the operator's machine, and naming it `host` would have been read as the latter.
#
# The four values are passed in by `make gate` when the host has a repository, for the same reason
# GATE_TRACKED is: in a linked worktree .git is a file naming a path under the parent checkout,
# which the container cannot see, so a git call inside /src answers "unknown" - and a header that
# says unknown while the tests pass is a provenance claim nobody can check. Order: what this
# process can see (a full checkout run bare), then what the host sent, then unknown.
git_q() { git -c safe.directory='*' "$@"; }
GATE_HEAD="${GATE_HEAD:-$(git_q rev-parse HEAD || echo unknown)}"
GATE_TREE="${GATE_TREE:-$(git_q rev-parse 'HEAD^{tree}' || echo unknown)}"
GATE_DIRTY_N="${GATE_DIRTY_N:-$(git_q status --porcelain | wc -l | tr -d ' ')}"
GATE_DIRTY_H="${GATE_DIRTY_H:-$(git_q status --porcelain -z | sha256sum | cut -c1-12)}"
# The image id is what pins everything the Go version does not name - glibc, sqlite, and the git the
# safe.directory floor depends on. A container cannot discover its own image id, so `make gate`
# passes it in; run bare, the field says so rather than going quietly blank.
GATE_IMAGE_ID="${GATE_IMAGE_ID:-unknown (not passed by make gate)}"

# Build mode is derived from the tree, never from a flag a contributor can forget. It is printed
# at the top of the header and in every step log's first line, so a green gate says which checks
# were in scope before any result is read.
#
# The question is put to the module's own generator, not to a list of paths in this file: the
# internal contract documents are internal process documents, this script ships, and a path into the
# internal tree written here is exactly the vocabulary the gate forbids (docs/building.md, "The
# published vocabulary check"). contractgen knows the three documents by ROLE and resolves them by
# file name under its -internal-docs directory; this file only consumes the verdict.
#
# The answer is tri-state, not "skip if missing". All three present: an internal tree, and the drift
# check runs. None: an exported tree, and the drift step says NOT RUN in terms of what is unchecked.
# Anything in between is a broken tree, and the gate fails here rather than choosing a mode and
# grading a fixture against half its inputs.
if ! tree_mode="$(go run ./cmd/contractgen -tree-mode)"; then
	step "tree mode (which checks are in scope)"
	printf 'FAIL: cannot decide what this tree is (the generator said why, above); the gate grades an internal tree or an exported one, not half of either.\n'
	exit 1
fi
case "$tree_mode" in
internal)
	GATE_MODE=internal
	GATE_MODE_LINE="gate tree: internal (contract sources present; drift check enabled)"
	;;
public)
	GATE_MODE=public
	GATE_MODE_LINE="gate tree: public  (contract sources absent; drift check NOT RUN)"
	;;
*)
	step "tree mode (which checks are in scope)"
	printf 'FAIL: contractgen answered "%s"; the gate grades an internal tree or an exported one.\n' "$tree_mode"
	exit 1
	;;
esac

GATE_HEADER="gate run $(date -u +%FT%TZ) head=$GATE_HEAD tree=$GATE_TREE dirty=$GATE_DIRTY_N:$GATE_DIRTY_H mode=$GATE_MODE go=$(go version | awk '{print $3}') image=$GATE_IMAGE_ID container=$(hostname)"

run() { # run <name> <command...>
	name=$1
	shift
	step "$name"
	log="$GATE_LOG/$name.log"
	code_file="$GATE_LOG/.$name.status"
	# The header goes in first so the file identifies itself even when copied out of .gate, and
	# `tee -a` keeps live progress: the test step is the one most likely to look hung, and a step
	# that buffers for seven minutes reads as a dead gate. The status comes from a file because a
	# pipeline reports the status of `tee`, not of the command inside it.
	printf '%s\n' "$GATE_HEADER" >"$log"
	# Two reasons the status cannot be read from the pipeline itself, both verified in dash:
	# a bare `cmd; printf $?` in the group is aborted by `set -e` at the failed command before it
	# writes (the file then never appears and every failure reads as one code), and a pipeline's
	# `$?` is `tee`'s status, with no `pipefail` in POSIX sh to reach past it. The if/else form is
	# unaffected by `set -e`: a condition is not a command whose failure aborts the shell.
	{ if "$@" 2>&1; then printf '0' >"$code_file"; else printf '%s' "$?" >"$code_file"; fi; } | tee -a "$log"
	status="$(cat "$code_file" 2>/dev/null || echo 1)"
	rm -f "$code_file"
	if [ "$status" -ne 0 ]; then
		printf '\n--- FAILED: %s (exit %s; full output at %s)\n' "$name" "$status" "$log"
		exit "$status"
	fi
}

printf '%s\n' "$GATE_HEADER" >"$GATE_LOG/environment.log"

step "gate environment (self-describing evidence)"
# The header is printed here, not only written to the log. A provenance line a reader has to
# open .gate/environment.log to find is a number that does not name its tree in the transcript
# the operator reads; the whole point of head/tree/dirty is that the gate run on screen says
# which tree produced it. The line is also the first line of every step log below.
echo "$GATE_HEADER"
echo "$GATE_MODE_LINE"
echo "repo:            $(pwd)"
echo "image go:        $(go version)"
echo "image id:        $GATE_IMAGE_ID"
echo "image goversion: $(go env GOVERSION)"
echo "golangci-lint:   $(golangci-lint --version)"
echo "GOFLAGS:         $(go env GOFLAGS)"
echo "CGO_ENABLED:     $(go env CGO_ENABLED)"
echo "GOMAXPROCS:      ${GOMAXPROCS:-unset}"
echo "nproc:           $(nproc)"
echo "cgroup cpu.max:  $(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo 'n/a (cgroup v1 or none)')"
echo "go.mod:          $(grep -E '^(go|module) ' go.mod | tr '\n' ' ')"

# Makefile hygiene. Two failures are invisible in normal use: a target nobody declared `.PHONY`
# still runs, and a `.PHONY` name with no rule behind it is inert - so both survive every merge,
# review and `make help` that does not compare the two lists. They have already cost this repo
# twice: a verbatim port of an older Makefile over a newer one restored one name and dropped two
# targets, and two reviews graded the port because they checked what it ADDED and never diffed
# what it DELETED. A comparison is cheap and mechanical, so it belongs here rather than in a
# reviewer's memory. Direction matters: every explicit rule must be declared phony (in this
# repository no target's name is a file it builds - the artefacts go under OUT and .make-state),
# and every declared name must have a rule.
# Boundaries, so nobody over-reads it: this step reads the root Makefile only, and it does not model
# prerequisites or recipes - it asks whether the two lists name the same set, which is the invariant
# that drifted. A target that builds a file of its own name would be a false positive here; there is
# none in this repository, because artefacts go under OUT and .make-state. If one is ever added, the
# honest fix is to name it as an exception with its reason, not to weaken the comparison.
# It runs in public mode too: the export carries this Makefile, so the export gate grades it.
step "makefile hygiene (.PHONY matches the rules)"
if [ -f Makefile ]; then
	# Rule names: a target list at column 0, excluding pattern rules and `:=` assignments. Two arms
	# in one character class, and both are load-bearing: `[^=]` after the colon separates `target:`
	# from `NAME := value`, which is the whole trap in a Makefile grep, and `$` catches a rule that
	# ends at the colon - `target:` with no prerequisites. Dropping either arm hides a real rule:
	# without `$` a prerequisite-free target is invisible to the comparison (the exact shape a
	# dropped recipe line leaves behind), and without `[^=]` every `:=` assignment becomes a rule.
	awk -F: '/^[A-Za-z0-9][A-Za-z0-9_.% -]*:([^=]|$)/ {
		n = split($1, t, " ")
		for (i = 1; i <= n; i++) if (t[i] ~ /^[A-Za-z0-9][A-Za-z0-9_.-]*$/) print t[i]
	}' Makefile | sort -u > "$GATE_LOG/phony-rules.txt"
	sed -n 's/^\.PHONY:[[:space:]]*//p' Makefile | tr ' ' '\n' | grep -v '^$' | sort -u > "$GATE_LOG/phony-declared.txt"
	missing=$(comm -23 "$GATE_LOG/phony-rules.txt" "$GATE_LOG/phony-declared.txt" || true)
	dangling=$(comm -13 "$GATE_LOG/phony-rules.txt" "$GATE_LOG/phony-declared.txt" || true)
	if [ -n "$missing" ] || [ -n "$dangling" ]; then
		echo "FAILED: .PHONY and the rule list disagree"
		if [ -n "$missing" ]; then
			echo "  rules with no .PHONY declaration (an undeclared target cannot be reached by name twice):"
			echo "$missing" | sed 's/^/    /'
		fi
		if [ -n "$dangling" ]; then
			echo "  .PHONY names with no rule (dangling, and invisible in make help):"
			echo "$dangling" | sed 's/^/    /'
		fi
		echo "  lists: $GATE_LOG/phony-rules.txt $GATE_LOG/phony-declared.txt"
		exit 1
	fi
	echo "ok: $(wc -l < "$GATE_LOG/phony-rules.txt" | tr -d ' ') rules and $(wc -l < "$GATE_LOG/phony-declared.txt" | tr -d ' ') .PHONY names agree in both directions"
else
	echo "ok: no Makefile here"
fi

step "gofmt -l (formatting, module files only)"
# Scope: the module's tracked files, not the mount. `.worktrees/` holds sibling
# worktrees of this repo, each a nested module with its own go.mod; a root-scoped
# `gofmt -l .` walks into them, so one lane's dirty tree could fail another lane's
# gate. `go build/vet/test ./...` never get there: Go's package loader skips
# directories beginning with a dot, which is the whole reason `.worktrees` is out of
# scope - not that it is gitignored, which the Go tool never reads. A non-dot ignored
# directory (a vendored checkout at `vendor2/`) WOULD be walked by `./...`, and then
# this scoping would no longer cover lint and vet; the gofmt pin below still would.
# gofmt takes paths, not patterns, so it is the one step that must be pinned to
# `git ls-files` here.
# `-c safe.directory=*` because the mount is owned by the host user while the gate runs as
# another: without it git refuses the checkout and the scope check fails for a reason that has
# nothing to do with the code. The wildcard covers this one invocation only, and it is safe only
# because the mount is a build input whose ownership is the operator's; do not copy this line to
# a directory whose ownership you do not control. git 2.35.2 or newer is required to honour it
# (the pinned builder image carries 2.47.3); an older git fails the gate loudly here rather than
# silently skipping the scope check.
# `-o --exclude-standard` includes untracked-but-not-ignored files, so a lane that writes a new
# .go file and has not staged it yet is still checked; `.worktrees/` is gitignored, so sibling
# worktrees stay out.
tracked_go=$(git -c safe.directory='*' ls-files -z -co --exclude-standard '*.go' 2>/dev/null | tr '\0' '\n')

# A linked worktree checked out by `git worktree add` carries a `.git` *file* pointing at the parent
# repository's git dir. Mount only the worktree - which is what a reviewer grading a clean tree does -
# and that path does not exist inside the container, so git cannot answer and the scope check would
# find nothing and fail the gate on a tree that is perfectly good. That made a clean-tree gate run
# impossible outside the shared checkout (review 080, N2), which is exactly the partition that let a
# revert hide. Fall back to the filesystem, and say so loudly: the scope is then "every .go file not
# under a dot-directory", which is the same set git would have named for a normal checkout of this
# repository, but the reader must know which rule produced it.
scope_rule="git ls-files (tracked and untracked-not-ignored, module files only)"
if [ -z "$tracked_go" ]; then
	# Two very different trees reach this point, and they must not be treated alike. A linked worktree
	# has a `.git` *file* naming a git dir that lives in the parent repository; mounted without that
	# parent, git cannot read it, but the tree is a real checkout and the gate should grade it. A
	# directory that is not a checkout at all - an exported tarball, a copy with `.git` stripped - has
	# no `.git` entry and no git dir, and grading it under a different rule than the one this file
	# documents would weaken the refusal review 071 tested. So: `.git` present means "checkout I cannot
	# read", absent means "not a checkout" and the gate stops.
	if [ ! -e .git ]; then
		echo "FAIL: $(pwd) has no .git entry — the gate grades a checkout, not a copy. (A tree that has a .git directory git cannot read is a different case: it takes the worktree scope below.)"
		exit 1
	fi
	tracked_go=$(find . -name '*.go' -not -path '*/.*' -not -path './vendor/*' 2>/dev/null | sed 's|^\./||' | sort)
	if [ -z "$tracked_go" ]; then
		echo "FAIL: no Go files under $(pwd)"
		exit 1
	fi
	# One line, printed once: a scope note that repeats reads as doubt about the scope itself.
	scope_rule="find - every .go file outside dot-directories (git could not read this worktree's metadata; its git dir is outside the mount). This matches git's index for this repository only because the nested trees are .git, .gate and .worktrees"
	printf 'note: %s\n' "$scope_rule"
fi
unformatted=$(printf '%s\n' "$tracked_go" | xargs gofmt -l 2>&1 || true)
if [ -n "$unformatted" ]; then
	printf 'unformatted files:\n%s\n' "$unformatted"
	echo "FAIL: gofmt"
	exit 1
fi
echo "ok: gofmt found nothing to fix in $(printf '%s\n' "$tracked_go" | wc -l) files ($scope_rule)"

# The public fixtures are generated artefacts, and their inputs (the contract document, the contract
# ledger and the parity audit) are not shipped. So the drift guard lives here rather than in a test:
# the exported tree has the fixtures and no source to regenerate from, which is exactly why a test
# there could not check them.
#
# The guard reuses the mode derived once above, before the header, so the mode line and this step
# cannot disagree. Internal: regenerate into a temp directory in the pinned image and fail on any
# difference; the diff in the step log is the evidence. Public: say loudly, and by ROLE, that this
# check did NOT run, because a green gate must never be read as proof of a check that was skipped -
# and because a published gate log cannot name the internal documents it is missing. Broken trees
# never reach this step: the mode detector fails them by name.
case "$GATE_MODE" in
internal)
	run "contract fixture drift" sh -c '
set -eu
tmp="$(mktemp -d)"
go run ./cmd/contractgen -drift-out "$tmp"
status=0
if ! diff -u docs/public-contract/route-table.json "$tmp/route-table.json"; then
	printf "\nFAIL: docs/public-contract/route-table.json is stale; run make contract-fixture\n"
	status=1
fi
if ! diff -u docs/public-contract/parity-audit.json "$tmp/parity-audit.json"; then
	printf "\nFAIL: docs/public-contract/parity-audit.json is stale; run make contract-fixture\n"
	status=1
fi
rm -rf "$tmp"
if [ "$status" -ne 0 ]; then exit 1; fi
echo "ok: both fixtures match a fresh generation (Appendix R and the parity audit)"
'
	;;
public)
	step "contract fixture drift"
	printf 'NOT RUN: regenerating the two public fixtures from the internal contract documents and\n'
	printf '         diffing the result. The inputs are the contract document, the contract ledger and the\n'
	printf '         parity audit; this tree carries none of them, so there is nothing to regenerate from.\n'
	printf '         The route fixture is still graded against the router and docs/openapi.json by go test,\n'
	printf '         and parity_test.go still proves the MCP/REST mapping from the shipped audit fixture;\n'
	printf '         only "regenerate from the internal documents and diff" is unchecked.\n'
	;;
esac

step "go build"
# Compile every package. Main packages are linked too, so a broken main is a red
# gate, not a green one that only ran the type checker.
go build ./...
mains=$(go list -f '{{if eq .Name "main"}}{{.ImportPath}}{{end}}' ./... | sed '/^$/d')
if [ -n "$mains" ]; then
	printf 'linking: %s\n' "$(echo "$mains" | tr '\n' ' ')"
	# shellcheck disable=SC2086
	go build -o /tmp/gate-bin/ $mains
else
	echo "ok: no main packages yet (library-only tree); every package compiled"
fi

step "package provenance"
# `go build ./...` and `go test ./...` walk the FILESYSTEM, not the index. An ignored scratch
# directory inside the module therefore compiles, vets and tests as if it were product: it
# widens the step list, changes the package count and can turn the gate red for code that was
# never committed. A green gate has to describe the tree that was committed, so a package with
# no tracked files is a failure rather than a note.
#
# The subject is "is there a repository to ask", not "does .git sit here as a directory": in a
# linked worktree .git is a small FILE naming metadata under the parent checkout, which this
# container never sees, so a -d .git test sends the lanes - where the authoring happens - down
# the no-repository branch and the check never runs there. `make gate` therefore passes the
# tracked-file list in from the host ($GATE_TRACKED); a direct `sh scripts/gate.sh` falls back to
# git when the metadata is visible. Three cases are named differently on purpose: a mounted list,
# a readable repository, and no repository at all. Calling a worktree an export is how a green
# comes to describe a tree it did not measure.
tracked_list="${GATE_TRACKED:-}"
if [ -n "$tracked_list" ] && [ ! -s "$tracked_list" ]; then
	tracked_list=""
fi
# The list is NUL-separated, exactly as `git ls-files -z` writes it, because a path may contain a
# newline: a line count is not a path count and a line-prefix test is not a path-prefix test. Every
# read below is NUL-aware for that reason - the count counts the separators, and the membership test
# uses `grep -z`, whose `^` anchors at a record start rather than after a newline inside a path.
git_dir="$(git -c safe.directory='*' rev-parse --git-dir 2>/dev/null || true)"
if [ -n "$tracked_list" ] || [ -n "$git_dir" ]; then
	provenance_bad=""
	provenance_src=""
	if [ -n "$tracked_list" ]; then
		provenance_src="host list ($(tr -cd '\000' <"$tracked_list" | wc -c | tr -d ' ') tracked paths in the index)"
	fi
	for dir in $(go list -f '{{.Dir}}' ./...); do
		rel=${dir#"$PWD"}
		rel=${rel#/}
		[ -z "$rel" ] && rel=.
		if [ "$rel" = "." ]; then
			continue
		fi
		if [ -n "$tracked_list" ]; then
			# `-F` is not usable here: the question is "does a RECORD begin with this directory",
			# and grep's fixed-string mode has no anchor. Escaping the directory for the regex is
			# exact for the characters a module path can hold.
			escaped_rel=$(printf '%s' "$rel" | sed 's/[][\\.^$*]/\\&/g')
			if ! grep -qz -- "^$escaped_rel/" "$tracked_list"; then
				provenance_bad="$provenance_bad $rel"
			fi
		elif [ -z "$(git -c safe.directory='*' ls-files -- "$rel" | head -1)" ]; then
			provenance_bad="$provenance_bad $rel"
		fi
	done
	if [ -n "$provenance_bad" ]; then
		printf 'untracked package directories widened this run:%s\n' "$provenance_bad"
		printf '      Move scratch code out of the module, or commit it. The gate grades committed trees.\n'
		exit 1
	fi
	echo "ok: every package directory holds tracked files${provenance_src:+ - $provenance_src}"
elif [ -e .git ]; then
	# A repository marker that git refuses, and no list was mounted: not an export, and not
	# something to wave through.
	printf 'repository marker present but git cannot read it (%s) and no tracked list was passed\n' "$([ -d .git ] && echo 'directory' || echo 'file')"
	printf '      Run make gate, which passes the list from the host; this branch is what a hand-invocation reaches.\n'
	exit 1
else
	echo "ok: no repository here; unreachable in a graded run because the gofmt scope step refuses a tree with no .git"
	exit 1
fi

step "go vet"
go vet ./...

# D72(e) as amended: a test that has something to say on a PASSING run cannot use t.Logf (go test
# discards it without -v) or plain stderr (the go tool captures and drops it too). The test appends to
# whatever this names, and it names the step's own log, so the tolerated-breach record lands in the
# artefact the contract requires without making every package verbose.
# Absolute on purpose: `go test` runs each test binary with its working directory set to the PACKAGE,
# so a relative path lands in internal/dns/.gate/ and the write fails silently. GATE_LOG is absolute.
export DNS_TEST_TAIL_LOG="$GATE_LOG/go-test-race.log"
run "go-test-race" go test ./... -race -count=1

# The published vocabulary check, in two rules over one surface (docs/building.md, "The published
# vocabulary check"). The prohibition - review identifiers, lane-log names and references into the
# internal lane directory - is absolute and costs a text scan; a single hit fails, and every hit is
# printed with its file and line. The ratchet is unchanged: per-file counts of ruling references
# (Dnn, ADR-nnnn) are pinned; a count that RISES fails, a count that FALLS is allowed once the pin
# is regenerated.
#
# The surface is EVERY tracked path minus an enumerated internal-only exclusion list, not a hand-
# picked set of shipped files: a subset is what let a planted token sit in the Makefile and pass.
# The exclusion list is internal process documents that legitimately carry the vocabulary, and the
# check asserts at run time that scanned + excluded equals the tracked set, so a new file cannot
# fall outside both. The tracked list is the one make gate passes in from the host, read with
# `git ls-files`: the index, so a staged and not-yet-committed path is graded rather than the HEAD
# tree this run may already have moved past. Bare, this step falls back to the same `git ls-files`
# inside the container when the metadata is visible.
#
# Both rules run in both tree modes: an exported tree carries the same cmd/, internal/, Makefile,
# scripts/ and docs/openapi.json, so the same pin and the same prohibition cover the same surface
# without needing a manifest. A missing fixture is a failure: a ratchet that cannot find its pin
# has not measured anything.
if [ ! -e docs/public-contract/vocabulary-ratchet.json ]; then
	step "vocabulary"
	printf 'FAIL: docs/public-contract/vocabulary-ratchet.json is missing; the ratchet has no pin. Regenerate with make contract-fixture in an internal tree.\n'
	exit 1
fi
run "vocabulary" go run ./cmd/contractgen -vocab-check docs/public-contract/vocabulary-ratchet.json -tracked "$tracked_list"

run "golangci-lint" golangci-lint run ./...

printf '\n=== gate: PASS ===\n'
