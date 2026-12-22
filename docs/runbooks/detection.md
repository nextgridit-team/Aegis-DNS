# Detection — operator runbook

This runbook is for the operator who runs the behavioural detector pass and for the reader
who wants to know what the pass touches, what it never touches, and what to read when
something looks wrong. It describes the settings, the durable cursor, the bounded state a
detector keeps, and the one request that shows what the pass is doing.

Three facts hold the design together, and every section below is one of them:

- **Detection observes; it does not act.** A detector reads the recorded query log and
  raises candidates; blocking is the policy engine's job, reached by a person deciding to
  act on a finding. Nothing a detector computes reaches the answer path.
- **Every piece of detector state is bounded.** Per-client and per-domain maps hold at
  most their configured entries, and the pass reads at most its batch of rows. A busier
  network means more evictions and more passes, never more memory.
- **The pass may be late but never loses rows.** How far it has read is a durable cursor,
  and it advances only after a pass's other writes succeeded — so a failed pass re-reads
  the same rows, and a restart picks up where the last pass left off.

## The settings

The pass runs inside `aegisd`, and takes these from flags with an environment form for each:

| flag | environment | default | meaning |
| --- | --- | --- | --- |
| `-detection-enabled` | `AEGIS_DETECTION_ENABLED` | `true` | run the pass at all |
| `-detection-interval` | `AEGIS_DETECTION_INTERVAL` | `1m` | how often a pass starts |
| `-detection-batch` | `AEGIS_DETECTION_BATCH` | `5000` | the most recorded queries one pass reads |
| `-detection-warmup-rows` | `AEGIS_DETECTION_WARMUP_ROWS` | `50000` | the most rows a restart's state replay reads |
| `-detection-max-clients` | `AEGIS_DETECTION_MAX_CLIENTS` | `4096` | per-client state entries the detectors keep |
| `-detection-max-domains` | `AEGIS_DETECTION_MAX_DOMAINS` | `16384` | per-domain state entries the detectors keep |

They are `aegisd` settings rather than resolver settings because `aegisd` is the process
that reads the query log: the resolver neither records nor detects, and a bound it cannot
apply is a bound that quietly does nothing. Every setting is a bound on the pass's own work
— how often it starts, how much it reads, how much state its detectors keep — so no
setting can delay an answer.

All six are validated at start-up, before the store is opened and before the first pass. A
value that does not apply (a zero interval, a negative bound) is refused with the flag
named: a bound that does not apply is an unbounded pass, and that must stop the process at
boot, not surprise it at the first tick.

## What a pass does

A pass reads one batch of recorded queries past the durable cursor, in the order they were
recorded, feeds them to every registered detector, and — if every step succeeded — writes
the batch's newest row id back as the cursor. The cursor lives in the store (`detection_cursor`),
not in memory, so a restart continues from the last committed position rather than re-reading
the log.

Two consequences follow, and both are visible in status rather than inferred:

- **A slow pass is a late pass.** While a pass runs, the ticker drops ticks instead of
  stacking them; if a pass takes longer than the interval, the next pass starts when the
  current one finishes. The lag shows up as the cursor's age, not as a queue.
- **A failed pass re-reads its rows.** If collecting or committing fails, the cursor is
  left where it was, the pass reports `failed` with the error, and the next pass reads the
  same rows again. A partially-written pass loses nothing; the cost is that detectors see
  those rows twice, which is the safe direction — the design's worst case is a late or
  repeated finding, never a missed pipeline.

## Bounded state

A detector keeps its per-client and per-domain state in bounded maps built by the runtime,
each capped by `-detection-max-clients` or `-detection-max-domains`. When a map is full and
a new key arrives, the entry least recently touched by a pass is evicted and counted — the
order is the pass's own touch order, not a wall clock, so the same traffic always leaves the
same state behind.

Each structure reports its cap, its length and its eviction count in status. A detector
whose map is evicting constantly is a detector watching more clients than it holds state
for; the fix is the cap, not the memory.

## Restart: state is replayed, findings are not

After a restart, the pass replays recent rows — the ones behind the cursor that a previous
pass already processed — to rebuild the detectors' windows before the first new pass, so a
restart does not reset every client's baseline to empty. The replay reads no row older than
the widest window any detector declared and no more than `-detection-warmup-rows` rows.
Candidates raised during the replay are discarded: their findings were produced before the
restart, and re-raising them would double every finding on every restart. If the row budget
ends the replay early, the affected detectors report `warming` in status until their windows
fill again from live rows.

## Faults

A detector that panics is caught at its boundary. The panic is counted, the most recent one
is named in status, and the pass continues with the remaining detectors; the cursor still
advances. The rows the faulted detector missed are a hole in that detector's state, not a
stalled pipeline — the same trade as above: a late or degraded finding, never a stopped
one.

## Where to look

The composite status read (`GET /api/v1/status`, MCP `status`) carries a `detection` section
when the process runs detection, and no section at all when it does not — a process that
does not detect and a process that has detected nothing must not read the same. The section
carries the configuration in effect, how far behind the present the cursor is, the last
pass (rows, candidates, faults, outcome, error), the restart replay, and per-detector:
window, warming, bounded structures with their caps and evictions, and fault counts.

In this tree the runtime ships with no detector registered yet — the `detectors` list is
empty and the passes read and cursor past the log, but nothing computes a finding. The
first detector lands with the findings merge; until then the section is the runtime's own
health, not a threat picture.
