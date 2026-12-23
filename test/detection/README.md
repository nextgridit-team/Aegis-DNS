# Detection evaluation harness

One command scores every registered detector against a labelled synthetic
corpus, so tuning a detector is measurement, not guesswork:

```sh
go run ./test/detection/cmd/eval          # human-readable table
go run ./test/detection/cmd/eval --json   # one machine-readable object
go run ./test/detection/cmd/eval --seed 7 --batch 500
go run ./test/detection/cmd/eval --seeds 60   # totals over 60 corpora, a few seconds
```

It needs no network, reads no clock beyond the corpus's own timestamps, and
finishes in well under a minute (the default corpus is about 25,000 records; the
whole run is a few hundred milliseconds of compute).

## The corpus

`test/detection/corpus` generates the corpus from one seed: the same seed
regenerates the same corpus record for record, so a score is reproducible and
a threshold change that moves a score is the change, not the corpus.

The corpus's unit is the **client**. Each client is one instance of one
behaviour, with a binding (`desk-NN`, a client tag) and a label — `attack` or
`benign` — and the queries that behaviour produced over a three-hour window, or over
seventeen days in the history split.
A score labels a candidate by the client it is about: a candidate naming an
attack client is a true positive, one naming a benign client is a false
positive, and an attack client no candidate names is a false negative.

### Attack behaviours

| Behaviour | Shape |
| --- | --- |
| `tunnel` | many distinct high-entropy labels under one parent, on TXT — the tunnelling shape |
| `dga` | distinct random second-level names, mostly NXDOMAIN |
| `beacon` | one name on a fixed 60s interval for the whole window |
| `frequency` | a high sustained query rate over ordinary names |
| `breadth` | many distinct dictionary subdomain labels under one parent |
| `newdest` | a stable baseline, then a burst of distinct new names |

### Benign look-alikes

The benign set is deliberately made of traffic that shares a shape with the
attacks — the interesting question for a detector is not whether it fires on
obvious traffic but whether it can tell the attack shape from the benign
shape that shares it:

| Behaviour | Shape it shares |
| --- | --- |
| `cdn` | hashed distribution labels on cloud/CDN hosts — high-entropy labels like tunnels, but a small fixed set (cache warming) |
| `telemetry` | several endpoints on regular cadences — periodic like beacons, but interleaved multi-endpoint |
| `updates` | version-stamped cache-busting labels on update hosts — distinct-looking labels, fixed hosts |
| `mailauth` | SPF/DMARC TXT and MX on send, plus reversed-quad blocklist probes — encoded-looking labels under a fixed zone |
| `reversedns` | in-addr.arpa and ip6.arpa — long uniform-alphabet labels (32 nibbles for IPv6) |
| `discovery` | SRV lookups under `_service._tcp` labels — many labels under a few parents |
| `idn` | internationalized names in punycode wire form (`xn--`) — labels that read as encoded data |
| `browsing` | plain browsing on a handful of ordinary names — the control group |

### The split

Each behaviour gets five clients; the last two of every five are **held out**.
Both splits therefore contain every behaviour, and the split is deterministic:
the same seed always sends the same clients to the same split. The discipline
the split exists for: tune thresholds on the tuning split, then confirm on the
held-out split. A score that holds on tuning but drops on held-out is
overfitting to the generator, and that is exactly what the held-out split is
for.

### The challenge split

The held-out clients come from the same generators as the tuning clients, so they cannot show
agreement with the generator itself. The `challenge` split (`corpus/challenge.go`) holds
different shapes of the same causes: attacks that avoid the obvious form, and the ordinary
traffic closest to it. It has its own random stream, so adding to it never moves the other two
splits.

Its rules: a behaviour is added **before** the change it judges, and is never edited afterwards
to improve a score. Do not tune against it. When a result there leads to a change, that
behaviour has become tuning data for it, and the change needs new, unseen behaviours to confirm
it. Some behaviours are expected to fail and stay for that reason.

### The history split

A detector that learns what is usual for a day or more is still learning when three hours end, and
scores zero whatever it is worth. The clients of the `history` split (`corpus/history.go`) have
seventeen days: working hours, idle nights, weekends, a few domains of their own, the domains
everyone uses, and one or two new domains on most working days. What tells an attack from its
look-alikes begins on the fifteenth day.

**Judge a detector here when it learns, or compares with the past, for longer than three hours.**
New destinations is one, and so is any detector with a baseline of a day or a week. Such a detector
says nothing on the other splits, so a zero there is no evidence for or against it. Detectors with
windows of a few hours are scored here too, and what they name among these clients counts.

| Behaviour | Shape |
| --- | --- |
| `history-new-beacon` | attack: from day 15 on, one new domain about every forty minutes, day and night |
| `history-new-burst` | attack: forty new domains in one hour |
| `history-new-few` | attack: three new domains, two lookups each; expected to be missed |
| `history-new-at-night` | attack: one new domain, thirty times, from a machine that is idle at night |
| `history-server-new` | attack: a server that only ever used three domains uses a fourth |
| `history-night-rate` | attack: only known domains, but four lookups a minute in the middle of the night |
| `history-office` | nothing begins; the control group |
| `history-new-software` | four new domains at once, two of them every few hours from then on |
| `history-news-site` | a first visit to a site that loads content from thirty-five domains |
| `history-newcomer` | a machine first seen on day 15 |
| `history-returning` | used on day 1, then away for two weeks |
| `history-team-tool` | three clients start to use the same new service |
| `history-rare-job` | a server's job that runs every two weeks and has a domain of its own |
| `history-vendor-moved` | an agent whose schedule moves to a new domain |
| `history-monday-rush` | four lookups a minute every Monday at nine, after an idle weekend |
| `history-new-by-day` | attack: one new domain about every forty minutes, but only in working hours |
| `history-appliance-new` | attack: an appliance that asks for two names every four hours takes up a third |
| `history-late-night` | one night of work until one, with two new sites |
| `history-server-upgrade` | a server fetches packages from a new domain twice, in twenty minutes each |
| `history-time-zone` | a traveller whose working hours move by eight hours, with one new site |
| `history-till-new` | attack: a shop's till, silent after closing, asks for a new domain through two nights |
| `history-tablet-holiday` | a tablet used in the evening is used all morning in the holidays, with a new game |
| `history-burst-slow` | attack: thirty new domains, one about every twelve minutes |
| `history-burst-server` | attack: a server asks for twenty-five new domains in half an hour |
| `history-burst-night` | attack: twenty new domains in forty minutes, at night |
| `history-research` | an hour of reading on fourteen new sites, the first in two weeks |
| `history-researcher` | the same hour every Monday and Thursday |
| `history-mail-server` | a mail server that looks up new senders all day, and more on Mondays |
| `history-conference` | twelve new sites from a conference programme in three hours |
| `history-burst-weekend` | attack: eighteen new domains in ninety minutes on a day the machine is not used |
| `history-burst-busy` | attack: twenty-four new domains in two hours while the user browses the usual sites |
| `history-feed-import` | a reader with twenty-five new feeds fetches them all in a minute, every hour |
| `history-shopping` | ten new shops compared in seventy minutes, with a search now and then |
| `history-link-check` | a server checks the new links of a site once a week |
| `history-burst-camera` | attack: a camera goes through fourteen new domains in twenty-five minutes |
| `history-burst-server-few` | attack: a program on a server tries six new domains in half an hour |
| `history-burst-server-fast` | attack: forty new domains from a server in six minutes |
| `history-server-mirrors` | after an upgrade a server tries six new package mirrors in twenty-five minutes |
| `history-camera-firmware` | after new firmware a camera contacts five new names in a quarter of an hour, and keeps two |
| `history-server-install` | an application is built on a server from fourteen new domains in three minutes, three times |
| `history-server-images` | a server pulls four container images from eight new domains in half an hour |
| `history-burst-midnight` | attack: twenty new domains from a server in the half hour around midnight |
| `history-server-blocklists` | a server begins to fetch twenty new lists within a minute, every six hours |
| `history-server-previews` | a chat server begins to open the links people post, about one new site every twenty-five minutes |
| `history-server-partners` | an administrator enters fifteen new partner addresses on a server in half an hour |
| `history-burst-rounds` | attack: a program on a camera tries four new domains every fifteen minutes, five times |
| `history-server-patch-day` | three applications on a server are updated within an hour, each from three new domains |
| `history-server-digests` | a server checks three new links every half an hour through one afternoon |
| `history-server-rotation` | attack: a program on a server calls four new domains in turn, one about every twenty minutes |
| `history-camera-loader` | attack: a program on a camera loads parts from five new domains, then calls one of them every hour |
| `history-server-shadow` | attack: a program on a server calls a new domain within seconds of the server's own lookups |
| `history-server-agent` | a monitoring agent on a server reports to one new domain every hour |
| `history-camera-moved` | a camera's maker moves its two names to a new domain; the old ones are no longer asked for |
| `history-server-backup` | a server copies its data to a new service of three domains every night |
| `history-server-timer` | attack: a program on a server calls a new domain every hour, to within a few seconds |
| `history-camera-replaced` | attack: a program on a camera ends the maker's software and calls its own domain every three hours |
| `history-inventory` | a server checks the same forty hosts every night |
| `history-inventory-large` | the same with a hundred and fifty hosts |
| `history-inventory-grows` | the same with thirty hosts, and one or two more every night |
| `history-audit-weekly` | an audit of sixty hosts every Monday |
| `history-walk-office` | attack: a person's machine goes through forty names of a network it never asked about |
| `history-walk-inventory` | attack: a server with a nightly inventory tries forty other names of the same network |
| `history-inventory-parts` | a server checks a hundred and eighty hosts, a third of them each night |
| `history-walk-within` | attack: a server with a nightly inventory tries thirty other names during the sweep |
| `history-job-nightly` | a server's job asks for five names a minute, a quarter of an hour every night |
| `history-job-alternate` | the same every other night |
| `history-job-grows` | the same every night, with more lookups each week |
| `history-workday-rush` | a person's tools are busy for a quarter of an hour each working day at about nine |
| `history-rate-beside` | attack: a server with a nightly job is as busy on one afternoon |
| `history-rate-above` | attack: a program adds twenty lookups a minute while the nightly job runs |
| `history-rate-nights` | attack: a person's machine is busy at three in the morning, from the fifteenth night on |
| `history-job-long` | a server copies its data for forty minutes every third night |
| `history-rate-after` | attack: a server with a nightly job is as busy again three hours after it |

The rules of the challenge split apply. The clients ask for about sixteen names a working day, far
less than real ones, so that two weeks fit into the size limit. The split therefore cannot say what
a normal rate is, or how much state a detector needs.

A pass never covers more than an hour of records, because the runtime reads new rows every minute and
never has a night and the next morning in one pass.

### How large the corpus may be

The limit comes from time: 60 corpora, the measurement a detector change quotes, must finish in
under a minute on one core of a laptop with every detector in the design registered. The test in
`corpus/corpus_test.go` holds that sum, and one number in it is measured:

```sh
GOMAXPROCS=1 go test -run xx -bench ScorePerRecord ./test/detection/eval
```

When the corpus reaches the limit, measure again, change the number that moved, and quote the
measurement in the pull request. If the time is really used up, make the detectors or the harness
faster. Do not remove or shorten a behaviour to make room. The number of clients per behaviour may
change only with every detector's results before and after, and never for behaviours whose clients
share names, because there the number is part of the case.

Every split is scored with **fresh detector instances** — a detector
keeps state, so scoring held-out through a detector that had already consumed
the tuning set would measure the concatenation, not the split.

## Registering a detector

A detector opts into measurement by constructing a fresh instance in
`test/detection/eval/detectors.go` — in the same change that adds the
detector, so a detector can never silently drift from the corpus it was
tuned on. Instances must be freshly constructed per call; the command calls
the registry once per split.

## Reading the result

```
corpus seed=7 clients=42+28+145+50 records=36141 behaviours=14+75+48

tuning split
  fixture.txt_shape          v1    window=0s     TP=3   FP=3   FN=15  candidates=153  precision=0.50 recall=0.17
    named 3/3 mailauth (benign)
    named 3/3 tunnel (attack)
    false positive: desk-53
    ...
held-out split
  ...
```

- **TP / FP / FN** are counted **per client**, not per candidate: a detector
  that raises fifty candidates about one client has found that client once.
  A score that counted candidates would reward verbosity instead of
  detection.
- **precision** is TP / (TP + FP): of the clients the detector named, the
  share that were attacks. **recall** is TP / (TP + FN): of the attack
  clients, the share the detector found. A detector that fires on nobody
  reads precision 1 and recall 0 — it is silent, not precise.
- **candidates** is the raw count before per-client collapsing, so a noisy
  detector is visible as a large gap between candidates and hits.
- **named n/m** lines give the clients named per behaviour. Recall is over every
  attack in the split, so a detector built for one behaviour reads low there and
  should be judged on its own line.
- **One seed is one draw.** A behaviour close to a threshold can pass on the
  default seed by luck. `--seeds 60` adds up 60 corpora, which is at least 60 clients
  for each challenge and history behaviour; quote that when a result matters.
- The false-positive client ids are listed under each row, so a report can
  say *which* benign look-alike fooled the detector — that is the
  actionable half of a false positive.
- Compare the two splits. **Tuning is where thresholds are tuned; held-out
  is where they are confirmed.** A gap between them is the overfitting
  signal.

`--json` prints the same rows as one object: `{"seed":…, "seeds":…, "corpus":"…",
"detectors":[{detector, version, window_seconds, split, true_positives,
false_positives, false_negatives, candidates, precision, recall,
true_positive_clients, false_positive_clients, behaviours}, …]}`. CI or a benchmark
harness can diff that object across changes; the seed regenerates the corpus
exactly.

## What a synthetic score does not prove

Stated plainly, because a number that is not qualified gets quoted without
its qualifications:

- **It does not prove a detection rate on real traffic.** The corpus is one
  generator's model of what attacks and look-alikes look like. Real tunnels
  do not use base32 labels of uniform length, real DGAs family, real
  telemetry stacks jitter under sleep and reconnect, and real networks
  carry mixtures no generator imagined. A score here ranks detectors
  against each other on a fixed corpus; it is not a field false-positive
  rate.
- **It does not prove robustness against an adversary who knows the
  detector.** The attack behaviours are honest shapes, not evasions. A
  tunnel that adds jitter, pads label lengths, or mixes in benign-looking
  traffic is a different evaluation, and this corpus does not contain it.
- **A high score can be memorization.** The corpus is generated by code in
  this tree; a detector tuned hard enough on the tuning split is fitting
  the generator's choices. That is exactly what the held-out split
  catches — but only the overfitting that survives into held-out data from
  the same generator. It cannot catch agreement with the generator itself.
- **The benign set is a floor, not a ceiling.** Passing the eight
  look-alikes here says nothing about the look-alikes nobody wrote down.
  A detector with a perfect score on this corpus can still page an
  operator nightly on some ordinary stack nobody thought to model.
- **The label is the client, so partial credit does not exist.** A
  detector that names the right behaviour on the wrong client, or the
  wrong behaviour on the right client, scores the same as one that is
  simply wrong. Evidence quality is the detector's own review's job.

The number this harness prints is good for exactly one thing: comparing
detectors, and versions of a detector, against the same fixed corpus. That
is what tuning needs — and everything it needs.
