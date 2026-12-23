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
| `-detection-quiet-close` | `AEGIS_DETECTION_QUIET_CLOSE` | `24h` | how long a finding's behaviour must stay away before the finding closes itself; at least the pass interval, at most `-detection-finding-window` ([retention](retention.md)) |

Each detector adds an enable switch and its thresholds:

| flag | environment | default | meaning |
| --- | --- | --- | --- |
| `-detection-subdomain-entropy-enabled` | `AEGIS_DETECTION_SUBDOMAIN_ENTROPY_ENABLED` | `true` | run the subdomain entropy detector |
| `-detection-subdomain-entropy-window` | `AEGIS_DETECTION_SUBDOMAIN_ENTROPY_WINDOW` | `2h` | how far back labels count |
| `-detection-subdomain-entropy-min-labels` | `AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_LABELS` | `16` | distinct generated-looking labels under one domain that raise (2 to 256; it also sizes the per-pair history at four times this) |
| `-detection-subdomain-entropy-min-characters` | `AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_CHARACTERS` | `384` | characters those labels carry together |
| `-detection-subdomain-entropy-min-bits` | `AEGIS_DETECTION_SUBDOMAIN_ENTROPY_MIN_BITS` | `6` | bits of evidence for generated text over words that one label needs to count |
| `-detection-dga-enabled` | `AEGIS_DETECTION_DGA_ENABLED` | `true` | run the DGA-like names detector |
| `-detection-dga-window` | `AEGIS_DETECTION_DGA_WINDOW` | `2h` | how far back failed names count |
| `-detection-dga-min-names` | `AEGIS_DETECTION_DGA_MIN_NAMES` | `12` | distinct unlikely names that do not exist that raise |
| `-detection-dga-min-bits` | `AEGIS_DETECTION_DGA_MIN_BITS` | `3` | bits of evidence for generated text that make a name unlikely |
| `-detection-dga-min-failed` | `AEGIS_DETECTION_DGA_MIN_FAILED` | `40` | distinct names of any kind that do not exist that raise when most lookups fail (2 to 256; it also sizes the per-client histories at four times this) |
| `-detection-dga-min-failed-percent` | `AEGIS_DETECTION_DGA_MIN_FAILED_PERCENT` | `60` | the share of the client's distinct domains that must fail for that |
| `-detection-beacon-enabled` | `AEGIS_DETECTION_BEACON_ENABLED` | `true` | run the beaconing detector |
| `-detection-beacon-window` | `AEGIS_DETECTION_BEACON_WINDOW` | `24h` | how far back contacts count; the longest interval that can raise is this divided by the samples |
| `-detection-beacon-min-samples` | `AEGIS_DETECTION_BEACON_MIN_SAMPLES` | `20` | intervals between contacts that raise (10 to 128; the per-name history holds twice this) |
| `-detection-beacon-min-duration` | `AEGIS_DETECTION_BEACON_MIN_DURATION` | `1h` | how long the name must have been regular |
| `-detection-beacon-min-regular-percent` | `AEGIS_DETECTION_BEACON_MIN_REGULAR_PERCENT` | `70` | the share of intervals that must fit the schedule |
| `-detection-tunnel-enabled` | `AEGIS_DETECTION_TUNNEL_ENABLED` | `true` | run the DNS tunneling detector |
| `-detection-tunnel-window` | `AEGIS_DETECTION_TUNNEL_WINDOW` | `3h` | how far back payload-shaped subdomains count |
| `-detection-tunnel-min-labels` | `AEGIS_DETECTION_TUNNEL_MIN_LABELS` | `20` | distinct payload-shaped subdomains under one domain that raise (2 to 256; it also sizes the per-pair history at four times this) |
| `-detection-tunnel-min-subdomain-length` | `AEGIS_DETECTION_TUNNEL_MIN_SUBDOMAIN_LENGTH` | `20` | mean characters those subdomains must carry |
| `-detection-tunnel-min-bits` | `AEGIS_DETECTION_TUNNEL_MIN_BITS` | `10` | bits of evidence for generated text over words that one subdomain needs to count |
| `-detection-tunnel-min-volume` | `AEGIS_DETECTION_TUNNEL_MIN_VOLUME` | `40` | payload-shaped queries under the domain, inside the window, that make the severity high |
| `-detection-tunnel-min-txt-percent` | `AEGIS_DETECTION_TUNNEL_MIN_TXT_PERCENT` | `50` | the share of those queries on TXT records that reads as a payload channel |
| `-detection-tunnel-min-name-length` | `AEGIS_DETECTION_TUNNEL_MIN_NAME_LENGTH` | `48` | mean length of the whole names that makes the finding high-confidence |
| `-detection-breadth-enabled` | `AEGIS_DETECTION_BREADTH_ENABLED` | `true` | run the subdomain breadth detector |
| `-detection-breadth-window` | `AEGIS_DETECTION_BREADTH_WINDOW` | `4h` | how far back host names count |
| `-detection-breadth-min-labels` | `AEGIS_DETECTION_BREADTH_MIN_LABELS` | `20` | distinct host names under one parent that raise (5 to 256; the per-parent history holds four times this) |
| `-detection-frequency-enabled` | `AEGIS_DETECTION_FREQUENCY_ENABLED` | `true` | run the query frequency detector |
| `-detection-frequency-window` | `AEGIS_DETECTION_FREQUENCY_WINDOW` | `10m` | the span the recent query rate is measured over, in whole minutes |
| `-detection-frequency-history` | `AEGIS_DETECTION_FREQUENCY_HISTORY` | `50m` | the span before the window the client's own baseline is measured over, in whole minutes |
| `-detection-frequency-min-rate` | `AEGIS_DETECTION_FREQUENCY_MIN_RATE` | `2.5` | queries per minute the recent rate must reach before any test applies |
| `-detection-frequency-min-sustained-rate` | `AEGIS_DETECTION_FREQUENCY_MIN_SUSTAINED_RATE` | `3` | queries per minute that are abnormal on their own, whatever the client's history says |
| `-detection-frequency-min-ratio` | `AEGIS_DETECTION_FREQUENCY_MIN_RATIO` | `3` | how many times its own baseline a changed rate must be |
| `-detection-frequency-min-mad` | `AEGIS_DETECTION_FREQUENCY_MIN_MAD` | `3` | how many baseline deviations a changed rate must clear its baseline by |
| `-detection-frequency-min-active-minutes` | `AEGIS_DETECTION_FREQUENCY_MIN_ACTIVE_MINUTES` | `6` | minutes of the window that must each carry at least half the floor's pace, so a burst does not read as a rate |
| `-detection-destination-enabled` | `AEGIS_DETECTION_DESTINATION_ENABLED` | `true` | run the new-destination detector |
| `-detection-destination-learning` | `AEGIS_DETECTION_DESTINATION_LEARNING` | `168h` | how long it learns which domains are in use, for the deployment and for each client, before it raises (96h to 336h) |
| `-detection-destination-min-hours` | `AEGIS_DETECTION_DESTINATION_MIN_HOURS` | `4` | separate hours of one day in which a client must ask for a new domain (2 to 24) |
| `-detection-destination-min-periods` | `AEGIS_DETECTION_DESTINATION_MIN_PERIODS` | `8` | separate five-minute periods of two hours in which a client must bring in new domains (3 to 24) |
| `-detection-block-retries-enabled` | `AEGIS_DETECTION_BLOCK_RETRIES_ENABLED` | `true` | run the repeated-blocked-attempt detector |
| `-detection-block-retries-window` | `AEGIS_DETECTION_BLOCK_RETRIES_WINDOW` | `24h` | how far back blocked attempts count (1h to 7d) |
| `-detection-block-retries-min-attempts` | `AEGIS_DETECTION_BLOCK_RETRIES_MIN_ATTEMPTS` | `6` | counted attempts, in separate minutes, that raise a finding (2 to 1440) |
| `-detection-block-retries-min-span` | `AEGIS_DETECTION_BLOCK_RETRIES_MIN_SPAN` | `30m` | span from the first to the last counted attempt that raises a finding (1m to the window) |

They are `aegisd` settings rather than resolver settings because `aegisd` is the process
that reads the query log: the resolver neither records nor detects, and a bound it cannot
apply is a bound that quietly does nothing. Every setting is a bound on the pass's own work
— how often it starts, how much it reads, how much state its detectors keep — so no
setting can delay an answer.

All of them are validated at start-up, before the store is opened and before the first pass. A
value that does not apply (a zero interval, a negative bound) is refused with the flag
named: a bound that does not apply is an unbounded pass, and that must stop the process at
boot, not surprise it at the first tick.

## What a pass does

A pass reads one batch of recorded queries past the durable cursor, in the order they were
recorded, feeds them to every registered detector, and writes the findings and the batch's newest
row id, the cursor, in one transaction. The cursor lives in the store (`detection_cursor`),
not in memory, so a restart continues from the last committed position rather than re-reading
the log.

Two consequences follow, and both are visible in status rather than inferred:

- **A slow pass is a late pass.** While a pass runs, the ticker drops ticks instead of
  stacking them; if a pass takes longer than the interval, the next pass starts when the
  current one finishes. The lag shows up as the cursor's age, not as a queue.
- **A failed pass re-reads its rows.** If collecting or committing fails, the cursor is
  left where it was, the pass reports `failed` with the error, and the next pass reads the
  same rows again. A failed pass wrote nothing, so no finding is lost or counted twice; the
  cost is that detectors see those rows twice.

## Bounded state

A detector keeps its per-client and per-domain state in bounded maps built by the runtime,
each capped by `-detection-max-clients` or `-detection-max-domains`. When a map is full and
a new key arrives, the entry least recently touched by a pass is evicted and counted — the
order is the pass's own touch order, not a wall clock, so the same traffic always leaves the
same state behind.

Each structure reports its cap, its length and its eviction count in status. A detector
whose map is evicting constantly is a detector watching more clients than it holds state
for; the fix is the cap, not the memory.

## The subdomain entropy detector

`entropy.subdomain_labels` raises when one client asks for many distinct generated-looking
subdomains of one registrable domain inside the window. A label counts when its letters and
digits follow each other the way random characters do and not the way words do, in any of the
languages the measure was built from. It stops counting when the client asks for it again a
minute or more later, or when another client asks for it: that is how host names behave.

The evidence is the number of labels, the characters they carry, the mean bits per label and
the mean entropy ratio, each with its threshold, and up to three of the newest labels as
examples. Severity is `low`, or `medium` when the history is full; it is never `high`, because
the shape of a label cannot tell a payload from a lookup keyed by a hash.

Two kinds of label have an ordinary explanation and need a full history (four times
`-detection-subdomain-entropy-min-labels`, 64 by default) before they raise, always at `low`
severity. The evidence then says which it was:

- `context_hash_lookup_labels` and `context_hash_lookup_negative_percent`: names of one digest
  length, at least 75% answered "no such name" and at least one answered positively, as a service
  that lists some hashes does.
- `context_workload_name_labels`: a readable name with two generated parts of at most ten
  characters behind it, as cluster workloads have.

Expect it to name these ordinary clients, and check the examples before acting:

- **A mail server using a hash blocklist** that has had no positive answer yet, or that looks up
  more than 64 new hashes in the window.
- **A client resolving more than 64 new workload names** in the window.

An upload-only tunnel can copy a hash lookup service, down to an occasional positive answer. It is
then named only from 64 labels in the window instead of 16.

It does not see payloads encoded as pronounceable text, random registered names (they have no
subdomain), or a tunnel slower than its label threshold per window. The state is two maps capped
by `-detection-max-domains`, one per client and domain and one per domain; with both full of
completely used entries at the defaults they hold on the order of 100 MB. A client that sends
generated labels to more domains than the cap evicts older pairs, which shows as `evictions`.

## The DGA-like names detector

`dga.nxdomain_run` raises when one client asks for many registered names that do not exist. It
recognises two shapes and says in the evidence which one crossed:

- **Unlikely names**: at least 12 failed names that read as generated text. Severity `medium`.
- **A failing run**: at least 40 failed names of any kind, making up most of the domains the
  client asks for. This is what finds names built from dictionary words, and it is weaker
  evidence, so its severity is `low`.

Severity is `high` only when the client shows a failing run with at least 48 unlikely names in it.
A registrable domain counts once, whatever is asked under it. Names that local policy refused,
domains that resolved for any client inside the window, reverse lookups and private-use suffixes
such as `internal` and `lan` do not count. The finding is about the client, so its domain is empty.

Expect it to name a mail server that checks the sender domains of junk mail, now and then. A tool
that looks for unregistered names, such as a brand monitor, has exactly the shape it looks for. It
does not see an algorithm whose names resolve, nor anything behind an upstream that answers
missing names with an address instead of NXDOMAIN.

## The beaconing detector

`beacon.fixed_interval` raises when one client keeps asking for one name on a schedule: at least 20
intervals over at least an hour, most of them within a quarter of the usual interval or of two or
three times it, which allows for missed beats. The evidence shows the interval, its jitter, the
share that fits, the number of intervals and how long it has gone on.

These do not raise: a name three or more clients use; a name two clients use that was there from the
start; two or more regular names of one registrable domain on one client, which is a service or an
open page; refused names; and private or reverse names.

Severity is `medium` when the name first appeared after the detector had been watching for an hour,
and `low` otherwise. It is also `low`, with `interval_near_usual_record_lifetime` in the evidence,
when the interval is at or just above a usual record lifetime such as 60 or 300 seconds. A client
that is always busy asks again when the record expires, so there the record may be setting the
interval. The query log does not hold record lifetimes, so the detector cannot settle it: look the
record up.

Expect it to name **the only device of its make**, asking for its one cloud name. By timing that is
a beacon, and only knowing the device settles it. It does not see a schedule spread over more
than eight names, an interval longer than 72 minutes, or malware on three or more clients that all use one name.

It also reads the client's own names together, because malware may keep one schedule and pick a
different name each time. That raises, with an empty domain and the names in `rotating_names`, when
2 to 8 names under different registrable domains, which no other client asks for and this one keeps
returning to, together keep a schedule: at least 85% of the intervals must fit. It does not raise
when the names are asked for together at each beat, as a feed reader does, or when one of them is
regular by itself. Expect it to name **a script that checks several sites in turn**, which has the
same timing and the same kind of names.

Its window is longer than the other detectors', so after a restart it reads `warming` until a day of
queries has been seen, and the replay reaches back a day within `-detection-warmup-rows`. A name
nobody asked for in that time counts as new again.

## The DNS tunneling detector

`tunnel.label_shape` raises when one client asks for many distinct, long, generated-looking
subdomains under one registrable domain, in queries that were answered. That is the shape of a
data channel over DNS: encoded chunks travel as labels, and the client comes back for the next
one. It is one updatable finding per client and domain, and its evidence is the six measures
that made it raise: distinct labels, mean characters those labels carry, bits of evidence for
generated text, payload-shaped query volume inside the window, the share on TXT records, and
the mean length of the whole names.

Severity is `high` when at least half the payload-shaped queries are on TXT records and the
volume passes 40; confidence is `high` when the whole names average 48 characters. A tunnel that
carries its data on A records raises at `medium`. Small chunks are another matter: a tunnel
whose labels sit under the label-length threshold does not raise at all — short labels carry
too few bits to read as payload — and it is the subdomain entropy detector that names that shape.

A subdomain only counts when the query was answered — a channel that works is the thing worth
naming — and when its label reads as generated text. Names that do not count:

- **Shared names**: another client asked for the same subdomain under the same domain. Payload
  chunks are sent once; a name two clients look up is a name they both use. When enough distinct
  clients ask under one domain (eight at the defaults), the domain reads as shared
  infrastructure and stops raising for everyone while those asks stay inside the window — a
  window after the last of them asks, the quiet lapses, and a lone client there raises again.
- **Names returned to**: the client resolved this subdomain before, more than a minute ago. A
  retry, or an A and AAAA pair, does not count as a return.

Expect it to stay quiet on ordinary benign traffic: hashed pod names and cache-busting labels
carry too few bits and are reused or shared, not streamed. One shape does get named: a busy
container platform generating many distinct service names per client reads as a channel, at
`medium` severity, the same misjudgement the subdomain entropy detector makes of it. It does not
see payloads encoded as pronounceable text, a channel that hops to a fresh registrable domain
every few labels, a tunnel slower than its label threshold per window, or a tunnel whose
queries were mostly not answered. The subdomain breadth detector names the pronounceable shape
it misses; the subdomain entropy detector names the mostly-unanswered one. The state is two maps
capped by
`-detection-max-domains`, one per client and domain and one per domain; with both full of
completely used entries at the defaults they hold on the order of 100 MB. A client that sends
payload-shaped labels to more domains than the cap evicts older pairs, which shows as
`evictions`.
## The subdomain breadth detector

`breadth.parent_labels` raises when one client asks for at least 20 different host names directly
under one parent inside the window, at least twice as many as any other client. That is how walking
a list of likely names looks. The evidence is the number of names, the ratio to the broadest other
client, how their text reads, how many did not exist, and three examples. Severity is `low`, or
`medium` when at least half of the names do not exist; it is never `high`.

A name does not count when another client asks for it too, when the client comes back to it twice, or
when local policy refused it. Names that differ only in their numbers are one name while the numbers
exist, as in a server farm. When at least a quarter of them do not, each missing one counts, and one
existing one with it: that is how `srv01`, `srv02`, `srv03` reads when somebody is guessing. The evidence
then has `numbered_hosts`. Numbers from 1000 up are taken for identifiers. Service-discovery labels, internationalized names, labels over 20 letters and private suffixes are left out.

Expect it to name these ordinary clients, and check the examples before acting:

- **A monitor or inventory tool**, on its first sweep of a set of hosts.
- **An audit tool** calling every service of a cloud region once.
- **A person opening many customer workspaces** that each have their own subdomain.
- **A tool going through numbered machines** of which many are switched off or gone, and a client of a
  very large farm with retired hosts: about 100 hosts with one in five missing, or 200 with one in ten.

**A routine sweep raises once.** When a client raises, the existing names it met are stored, and they do not count
again in a later sweep, also after a restart. New names always count, so a walk by the same client still raises; the
evidence then has `hosts_of_earlier_sweeps`, the number of names left out. Names that did not exist are never stored,
so a list of guesses raises each time. The same walk over names that all exist raises only the first time: read that
finding before you close it. Up to 512 names are kept for each client and parent, and a larger sweep raises again; `drops` of
`swept_parents` in the status shows that. What no sweep repeats for 35 days is removed. The stored rows hold hashes,
which need the same care as those of the new-destination detector below.

It does not see a walk over numbered hosts that nearly all exist, one slower than its threshold per window, one that asks
for every name three times with pauses, or two clients walking the same list. Its state is two maps
capped by `-detection-max-domains`; completely full at the defaults they hold about 210 MB. The stored names are
capped by `-detection-max-clients` and add up to 17 MB.

## The query frequency detector

`frequency.client_rate` raises when one client's recent query rate is far from its own recent past,
or high enough on its own. The rate is per minute, over the window; the baseline is the client's own
per-minute counts over the history before the window, reduced to a median and a median deviation, so
one burst neither poisons the baseline nor hides in it. Two findings come out:

- **A changed rate**: at least `min-ratio` times the baseline median and at least `min-mad` median
  deviations above it. Severity `low`, because a rate change cannot tell a payload from a backup.
- **A sustained rate**: `min-sustained-rate` queries per minute whatever the history says. This is
  what finds a client that has been busy since before the detector started watching. Severity
  `medium`.

Three guards keep ordinary clients out. The recent rate must first reach `min-rate`, so a quiet
client's doubling from one query to two is not a change. At least `min-active-minutes` minutes of the
window must each carry at least half the floor's pace, so a burst — a hundred queries in the first
minute after login — is wide but not deep, and reads as a burst, not a rate. And a client whose
observed life is shorter than the window plus the history reads `warming`: a baseline is the
client's own past, and a client without one has nothing to compare against.

Expect it to name **a vulnerability scanner on a schedule** and **a software updater or backup that
runs at full speed for a quarter of an hour**: while those run, the rate is real, and the detector
cannot see the schedule, only the minutes. It also names, once and at low severity, **a laptop that
sleeps and wakes**: a client quiet past its whole history that comes back above the floor reads as
changed against the quiet it resumes from, at low confidence because the baseline holds nothing,
and stays one finding while the rate holds, until the resumed minutes become its own baseline. It
does not see a tunnel throttled below the floor — that
is the floor's whole job — nor a rate that rises slowly enough that each window is only a little
above the fifty before it. A client that has always been busy names nothing until its rate changes,
which is the point of comparing a client with itself.

The history split of the evaluation corpus measures the day-scale shape of this: **a Monday
morning's rush after an idle weekend** reads exactly like the laptop that wakes — the baseline it
resumes from is a weekend of quiet, and it is named once, at low severity, for the same reason. The
split's night-rate attack runs at the same four lookups a minute as the Monday rush; what separates
them is the hour of the day, which the detector does not model — it cannot see the schedule, only
the minutes — so no threshold names one without the other. A client's burst of new destinations in a
single hour is mostly below the active-minute bar as well, for the wide-not-deep reason above.

Its state is one per-client ring of per-minute counts, capped by `-detection-max-clients`; a ring
holds the window and the history plus the minute in progress. After a restart the replay needs a
window and a history of the client's rows before the ring is full, and until then the client reads
`warming`.

## The new-destination detector

`destination.new_for_client` raises when one client keeps asking for a domain that nobody on the network
used before, in at least 4 separate hours of a day. New alone is not enough, because people open new sites
every day. The hours count only when the client's own past says they are unusual:

- **The client is normally idle then**, and asks for none of its usual domains in those hours. The evidence
  has `usually_idle_hours`.
- **The client runs around the clock and hardly ever takes up new domains**, as a server or an appliance
  does. Then every hour counts, and the evidence has `new_domains_before`.

A domain is new for seven days after its first lookup, and only while at most two clients ask for it. Lookups
that found nothing or that policy refused do not count. Severity is always `low`.

**Many new domains in a short time** raise one finding for the client, with an empty `domain`. What counts is
in how many separate five-minute periods of two hours the client asked for a domain nobody used before: at
least 8, and at least three times as many as on its second busiest day of the last two weeks. A period in which it
also asked for a domain in normal use does not count. The evidence has `new_domain_periods`, with the last three
domains, and `times_usual`. Severity and confidence are `low`.

**For a server or an appliance half as many periods are enough**, when it also brings in at least 12 new domains
within the two hours. That is a client which runs around the clock and took up at most two new domains in the two
weeks before. The evidence then has `new_domains` and `new_domains_before` as well.

Expect this to name a person who opens many new sites straight from a list, such as a conference programme, and a
weekly job that goes through new domains, the second time it runs. On a server, expect it when somebody enters
many new addresses one after another, or when the server begins to check links that others send. An upgrade, an
installation or a few container images stay below the limits. It misses a program that works while the user is
browsing, one that is done within half an hour on a desktop or within a quarter of an hour on a server, and one that tries
only a few domains.

After an update from a build without this rule, the counting starts then and the first such finding can come a week
later. The status does not show that wait. An older build cannot read the rows of a newer one and learns for a
week again.

**It learns for a week before it raises anything.** The status shows it as `warming` until then. It also
judges no client it has known for less than that. What it learned is stored in the database with the read
position, so a restart does not start the week again. It does start again after four days without any lookup,
and when a domain in use had to be forgotten because `-detection-max-domains` is too small; evictions of
`domains` in the status show that. The stored rows hold hashes of client ids and domains, not the names.
Hashes of known names can still be recognised, so treat the table like the query log. It has no retention
setting: what nobody asked for during 35 days is removed.

**It supports the other detectors.** A finding of another detector about a client and a domain that is new in
this sense gets `domain_age_hours` in its evidence and one step more confidence. When another detector names
the same client and domain in the same pass, this detector's finding gets `agreeing_detectors` and one step
more. Severity does not change.

**Expect it to name a server or an appliance that takes up a new service**: a monitoring agent, a nightly backup,
public lists it begins to fetch, a camera whose maker moved to another domain. The query log cannot tell these from
a program that calls home. Regular lookups are no sign of a harmless service, because such a program can run from a
timer. Several domains that begin together are none either, and neither is a usual domain that is no longer asked
for, because a program can end the software that asked for it. So the detector makes no exception for them. Ask who
maintains the machine what changed at `first_seen`, and mark the finding as expected if that explains it. A service
with several domains raises one finding for each.

Expect it to name a program that begins to work at night on a machine that was never on at night, too. It does not
see a new domain used only in the client's working hours, a few single lookups, or a client whose machine was always
busy at night.

## The repeated-blocked-attempt detector

`block.repeated_attempts` raises when one client asks for one registered domain the policy blocks
six times or more, with the first and last of those attempts half an hour apart or more, inside a
day. One finding is held per client and domain: repeats merge into it, and the count, the first
and last seen, and the rule ids of everything that blocked the name are carried as evidence. A
CNAME rule that blocks a name is attributed to the name that was asked for, not the target the
policy refused to serve.

A count is an attempt, not a query. An A and an AAAA for the same name, and the retransmissions
behind them, arrive within seconds of each other and count once: a counted attempt is a new
minute, at least a quiet spell after the last one counted. So a stub resolver's retry cycle stays
one attempt, whatever minute boundary its burst crosses, and an advertising page behind a block
list, refreshing a few times an hour, stays under the threshold. A loop that retries every minute
for hours counts every time, whatever wrote it.

**Expect it to name malware retrying a blocked channel, and a contained client that keeps asking
for the domain it always used.** The second is the point: containment that takes everything away
still leaves the asking, and this finding is how you see it. Expect it to name anything that
keeps asking a blocked name on a schedule slower than a minute: a misconfigured client hammering
a name the resolver refuses for hours is named too, and that is a judgement you make, not a bug —
check what the blocking rule is for before you answer it. It does not name a blocked name asked
for a few times and then dropped, however loud each asking is inside its minute.

State is one bounded entry per client-and-domain pair, capped like every other detector's, and
evicted by the window when the client stops asking. Nothing is written to the database for this
detector; a restart replays it from the query log like the rest.

## Restart: state is replayed, findings are not

After a restart, the pass replays recent rows — the ones behind the cursor that a previous
pass already processed — to rebuild the detectors' windows before the first new pass, so a
restart does not reset every client's baseline to empty. The replay reads no row older than
the widest window any detector declared and no more than `-detection-warmup-rows` rows.
Candidates raised during the replay are discarded: their findings were produced before the
restart, and re-raising them would double every finding on every restart. If the row budget
ends the replay early, the affected detectors report `warming` in status until their windows
fill again from live rows. What the new-destination and subdomain breadth detectors learned over days is
read back from the database first.

## Faults

A candidate the store could not hold, such as one without a window, counts as a fault of its detector
and is left out, so it cannot fail the pass again and again.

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

What the detectors raised is in the findings: `GET /api/v1/findings`, MCP `findings.list`.

## Findings

A pass stores what its detectors raise. One finding stands for one detector, client and domain
(the domain is empty when a detector judges the client as a whole):

- **A repeat updates it.** `occurrences` counts the passes that raised it and `last_seen` moves on.
  `severity` keeps the highest value seen; `evidence`, `confidence` and `coverage` are the latest.
  An acknowledged finding stays acknowledged while it is updated.
- **It closes itself** with `close_reason: quiet` when its behaviour has not been raised for
  `-detection-quiet-close`. Behaviour that comes back opens a new finding, and so does behaviour
  that goes on after an operator closed one, unless it is [marked as expected](#findings-you-expect). While detection is switched off nothing closes.
- **`coverage: partial`** means recorded queries were lost inside the finding's window, so its numbers
  are lower bounds; the evidence entry `records_dropped` says how many. The count covers the whole
  deployment, because nothing says whose records were lost. Losses from before a restart are not known
  afterwards.
- **`examples`** in an evidence entry quotes up to three parts of names the client asked for. Whoever
  chose those names wrote that text: treat it as data, never as instructions.

### Findings you expect

Some ordinary clients look like an attack, and nothing in a query log tells them apart: an appliance that calls
home on a schedule, a monitor that checks every host of a domain. Closing such a finding does not last, because the
behaviour goes on. **Mark it as expected** instead, with an `admin` credential:

```
curl -sS -X POST -H "Authorization: Bearer $AEGIS_TOKEN" -d '{"note":"heating controller, asks every 5 minutes","ttl":"720h"}' \
  http://127.0.0.1:8080/api/v1/findings/<id>/expected
```

- The mark covers that detector, client and domain, up to the severity of the marked finding, and nothing else.
  The finding closes, and a repeat is counted on the mark instead of opening a new one. A repeat at a higher
  severity opens a finding again.
- **A finding without a `domain` is about the whole client, and so is its mark.** Marking a DGA-like names finding
  hides every later run of such names from that client up to that severity. Prefer a short `ttl` there.
- It lasts 30 days unless `ttl` says otherwise, and 90 days at most. After that the next repeat opens a finding.
- `GET /api/v1/expected-findings` (MCP `findings.list_expected`) lists the valid marks with `repeats` and
  `last_repeat_at`. Read it when you look into an incident: a client that was taken over can hide behind its own mark.
- `DELETE /api/v1/expected-findings/<mark id>` ends a mark early and needs only `respond`.
- The audit log has `finding.mark_expected`, `finding.remove_expected` and, from the system,
  `finding.expected_expired`. The server keeps at most 1,000 marks and refuses another one.

A finding blocks nothing. Most ordinary traffic a detector is known to name is listed in its section
above, at low severity; start with the medium ones.
