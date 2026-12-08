# genlist — the criterion-7 synthetic blocklist

Writes the fixture the 1,000,000-entry scale measurement is taken on: `n` lines of
`0.0.0.0 host<i>.block.example`, in index order, nothing else. It is byte-identical to the
generator inside the measurement instrument — verified by `sha256sum` against the harness's own
list for the same `n` — so a digest or RSS figure measured with one can be reproduced with the
other.

```
go run -tags proof ./cmd/genlist -n 1000000 -o /tmp/aegis-m2-scale/list.txt
```

`sha256` of the 1,000,000-line file (32,888,890 bytes):
`b76d184f30a183269b991c2b7a21eda71800e7c6abca0be4750016ace922c37a`.
Regenerate it and compare before re-using a recorded number; a different fixture invalidates the
comparison.

Deterministic and unseeded by construction: there is exactly one line per index and no
randomness to seed. The `proof` build tag keeps it out of `go build ./...` and out of the
shipped binary.

## What this does and does not restore

It makes the **fixture** reproducible from the repository. The **measurement instrument**
(`dist/m2proof`, whose `scale` subcommand reads this file through the real adapter, store and
compiler) lives outside the repository under `dist/`, which is gitignored; a reader can rebuild
the fixture but not the exact measuring binary. The record should say so rather than imply the
series is re-runnable end to end — the fixture is.
