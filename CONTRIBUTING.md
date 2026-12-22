# Contributing to Aegis DNS

Changes move from issue to pull request to review to merge. Proposing an issue first keeps the
work visible before code exists, and every pull request closes one.

## Issues

Open an issue before you write code: state the problem, the evidence for it, and acceptance
criteria as a checklist. Work carries a status label and belongs to one of four milestones, so a
glance at the tracker shows what is happening and what is planned. An issue that needs others
first lists them on a `Depends on:` line.

## Branches

Branch from `main`, which is the only development base, and name the branch for the change. Keep
commits to one logical change each, in the style of the history: an area prefix, then an
imperative summary (`docs: …`, `building: …`). Stage named files, not everything.

## The gate

`make gate` is the only accepted evidence that a change builds and passes. It runs in one pinned
container, so the host toolchain does not decide the result: gofmt, `go build`, `go vet`,
`go test -race -count=1`, the published vocabulary check and `golangci-lint`. You need Docker.
CI runs the same gate, plus the image builds, on every pull request that targets `main`. See
[docs/building.md](docs/building.md) for what each stage checks and how to read a failure.

## Review

A maintainer reviews every pull request before it merges; passing the automated checks alone is
not approval. Expect findings to name the file and line with a suggested fix, and answer them in
the pull request. Your own approval of your own change does not count — someone else reviews it.

## Merging

Pull requests are squash-merged when they close their issue, every CI check is green, the branch
is up to date with `main`, and review has approved them. A merge to `main` publishes container
images, so the branch you hand over is the one that ships.

## Data and docs

DNS query logs are a record of what people do: use synthetic data only — `*.test`, `*.example`,
the documentation address ranges — never records from a live resolver, and never credentials. A
change an operator can notice adds a dated entry to [RELEASE-NOTES.md](RELEASE-NOTES.md). A
change to a route, flag, default or command updates the documentation lines that would otherwise
become wrong.

Report suspected vulnerabilities privately through [SECURITY.md](SECURITY.md), not in an issue.
