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
git_q() { git -c safe.directory='*' "$@" 2>/dev/null; }
GATE_HEAD="$(git_q rev-parse HEAD || echo unknown)"
GATE_TREE="$(git_q rev-parse 'HEAD^{tree}' || echo unknown)"
GATE_DIRTY_N="$(git_q status --porcelain | wc -l | tr -d ' ')"
GATE_DIRTY_H="$(git_q status --porcelain -z | sha256sum | cut -c1-12)"
# The image id is what pins everything the Go version does not name - glibc, sqlite, and the git the
# safe.directory floor depends on. A container cannot discover its own image id, so `make gate`
# passes it in; run bare, the field says so rather than going quietly blank.
GATE_IMAGE_ID="${GATE_IMAGE_ID:-unknown (not passed by make gate)}"

# Build mode is derived from the tree, never from a flag a contributor can forget. It is printed
# at the top of the header and in every step log's first line, so a green gate says which checks
# were in scope before any result is read. The two internal sources are the drift check's inputs;
# their presence is also what distinguishes an internal checkout from an exported one. Exactly one
# present is a partial tree and the gate fails rather than choosing a mode.
# Three internal sources feed the two fixtures: Appendix R and the ledger for the route table, the
# parity audit and the ledger for the audit fixture. The rule is all-or-none: all three present means
# an internal tree and the drift check runs; none means an exported tree and it says NOT RUN;
# anything in between is a broken tree and the gate fails. The exported line names the sources by
# role rather than by path, because a published gate prints it and those paths point at internal
# documents a public reader cannot have (docs/building.md, "The published vocabulary check").
drift_inputs=0
if [ -e docs/service-interfaces.md ]; then
	drift_inputs=$((drift_inputs + 1))
fi
if [ -e docs/lanes/CONTRACT-VERSION.md ]; then
	drift_inputs=$((drift_inputs + 1))
fi
if [ -e docs/lanes/PARITY-AUDIT.md ]; then
	drift_inputs=$((drift_inputs + 1))
fi
case "$drift_inputs" in
3)
	GATE_MODE=internal
	GATE_MODE_LINE="gate tree: internal (contract sources present; drift check enabled)"
	;;
0)
	GATE_MODE=public
	GATE_MODE_LINE="gate tree: public  (contract sources absent; drift check NOT RUN)"
	;;
*)
	GATE_MODE=partial
	GATE_MODE_LINE="gate tree: partial (${drift_inputs} of 3 contract sources present; this tree is broken and the gate will fail)"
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

# The public fixture is a generated artefact, and its inputs (the contract document and the lane
# ledger) are not shipped. So the drift guard lives here rather than in a test: the exported tree
# has the fixture and no source to regenerate from, which is exactly why a test there could not
# check it.
#
# The guard is tri-state, not "skip if missing". Both inputs present: regenerate into a temp file
# in the pinned image and fail on any difference; the diff in the step log is the evidence. Both
# absent: the exported tree - say loudly that this check did NOT run and why, because a green gate
# must never be read as proof of a check that was skipped. Exactly one present: FAIL. That is the
# important branch - a tree that carries either source must carry both, so deleting the ledger
# from an internal tree cannot silently turn the drift check off while the contract document is
# still there. The mode was derived once above, before the header; reuse it rather than
# recomputing, so the mode line and this step cannot disagree.
case "$drift_inputs" in
3)
	run "contract fixture drift" sh -c '
set -eu
tmp="$(mktemp)"
auxtmp="$(mktemp)"
go run ./cmd/contractgen -contract docs/service-interfaces.md -version-file docs/lanes/CONTRACT-VERSION.md -out "$tmp"
go run ./cmd/contractgen -audit docs/lanes/PARITY-AUDIT.md -version-file docs/lanes/CONTRACT-VERSION.md -audit-out "$auxtmp"
status=0
if ! diff -u docs/public-contract/route-table.json "$tmp"; then
	printf "\nFAIL: docs/public-contract/route-table.json is stale; run make contract-fixture\n"
	status=1
fi
if ! diff -u docs/public-contract/parity-audit.json "$auxtmp"; then
	printf "\nFAIL: docs/public-contract/parity-audit.json is stale; run make contract-fixture\n"
	status=1
fi
rm -f "$tmp" "$auxtmp"
if [ "$status" -ne 0 ]; then exit 1; fi
echo "ok: both fixtures match a fresh generation (Appendix R and the parity audit)"
'
	;;
0)
	step "contract fixture drift"
	printf 'NOT RUN: docs/service-interfaces.md, docs/lanes/CONTRACT-VERSION.md and docs/lanes/PARITY-AUDIT.md are all absent.\n'
	printf '         This is the exported tree: it ships docs/public-contract/{route-table,parity-audit}.json\n'
	printf '         but not their internal sources, so regeneration drift cannot be checked here. The\n'
	printf '         route fixture is still graded against the router and docs/openapi.json by go test, and\n'
	printf '         parity_test.go still proves the MCP/REST mapping from the shipped audit fixture; only\n'
	printf '         "regenerate from the internal documents and diff" is unchecked.\n'
	;;
*)
	step "contract fixture drift"
	printf 'FAIL: %s of 3 drift inputs are present (docs/service-interfaces.md=%s, docs/lanes/CONTRACT-VERSION.md=%s, docs/lanes/PARITY-AUDIT.md=%s); they are all-or-none.\n' \
		"$drift_inputs" \
		"$([ -e docs/service-interfaces.md ] && echo present || echo absent)" \
		"$([ -e docs/lanes/CONTRACT-VERSION.md ] && echo present || echo absent)" \
		"$([ -e docs/lanes/PARITY-AUDIT.md ] && echo present || echo absent)"
	printf '      A tree that carries either source must carry both; removing one does not disable this check.\n'
	exit 1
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
git_dir="$(git -c safe.directory='*' rev-parse --git-dir 2>/dev/null || true)"
if [ -n "$tracked_list" ] || [ -n "$git_dir" ]; then
	provenance_bad=""
	provenance_src=""
	if [ -n "$tracked_list" ]; then
		provenance_src="host list ($(wc -l <"$tracked_list" | tr -d ' ') tracked paths at HEAD)"
	fi
	for dir in $(go list -f '{{.Dir}}' ./...); do
		rel=${dir#"$PWD"}
		rel=${rel#/}
		[ -z "$rel" ] && rel=.
		if [ "$rel" = "." ]; then
			continue
		fi
		if [ -n "$tracked_list" ]; then
			if ! awk -v p="$rel/" 'index($0, p) == 1 { found = 1; exit } END { exit !found }' "$tracked_list"; then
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
# artefact the ruling requires without making every package verbose.
# Absolute on purpose: `go test` runs each test binary with its working directory set to the PACKAGE,
# so a relative path lands in internal/dns/.gate/ and the write fails silently. GATE_LOG is absolute.
export DNS_TEST_TAIL_LOG="$GATE_LOG/go-test-race.log"
run "go-test-race" go test ./... -race -count=1

# The published vocabulary check, in two rules over one surface (docs/building.md, "The published
# vocabulary check"). The prohibition - review identifiers, lane-log names and references into the
# internal lane directory - is absolute and costs a text scan; a single hit fails, and every hit is
# printed. The ratchet is unchanged: per-file counts of ruling references (Dnn, ADR-nnnn) under the
# shipped paths are pinned; a count that RISES fails, a count that FALLS is allowed once the pin is
# regenerated. Both run in both tree modes, because the surface is shipped paths rather than
# internal documents - an exported tree has the same cmd/, internal/, docs/openapi.json and
# docs/building.md, so the same pin and the same prohibition cover the same surface without needing
# a manifest. A missing fixture is a failure: a ratchet that cannot find its pin has not measured
# anything.
if [ ! -e docs/public-contract/vocabulary-ratchet.json ]; then
	step "vocabulary"
	printf 'FAIL: docs/public-contract/vocabulary-ratchet.json is missing; the ratchet has no pin. Regenerate with make contract-fixture in an internal tree.\n'
	exit 1
fi
run "vocabulary" go run ./cmd/contractgen -vocab-check docs/public-contract/vocabulary-ratchet.json

run "golangci-lint" golangci-lint run ./...

printf '\n=== gate: PASS ===\n'
