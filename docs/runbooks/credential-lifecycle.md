# Credentials — bootstrap, rotation and recovery

This runbook is for the operator who has to hand a credential to an agent, take one away, or get
back in after the last one is gone. It describes the four scopes and what each can do, the one
supported way to mint the first credential, how to rotate without a gap, and how to recover when no
admin credential is left.

This runbook is written against the images this tree builds (`make compose-build`; the base images are
pinned in `make/vars.mk`) on a stack started with `docker compose -p aegis-dns up -d`. The parts
that vary by deployment — a token id, an instant, a byte count — are written `…`, not invented.
Blocks marked *abridged* show the fields an operator acts on; the fields that were left out are
named beside the block, and no field is written that the output does not carry. A block marked
*complete* is the entire response.

## The scopes

There are four. Three of them form a ladder where authority only widens: `admin` implies
`respond` implies `read`. The fourth, `evidence`, is a satellite outside the ladder.

| scope | may |
|---|---|
| `read` | list and get policies, approvals, tokens (admin only), feeds, queries, findings, stats, events; verify the audit chain; preview a policy |
| `respond` | everything `read` can, plus create a **temporary** policy (`ttl` + `incident_id`) that expires on its own, acknowledge or close a finding, and remove a mark on an expected finding |
| `admin` | everything `respond` can, plus permanent policy create/update/revert/delete, feeds, publish, token issue/revoke, deciding an approval, and marking a finding as expected |
| `evidence` | submit a batch of external records to `POST /api/v1/evidence` (or the `evidence.submit` MCP tool) — and nothing else |

The `evidence` scope exists so a source outside this product — an EDR, a firewall, a WAF — can
feed records in without learning anything about what this product observed: it implies nothing,
not even `read`, and only `admin` widens into it (an admin credential's scopes list carries
`evidence`). Pointing a source at the intake is described in `docs/runbooks/evidence.md`.
`docs/runbooks/evidence.md` says how to mint a feeder credential.

There is no separate approval scope: deciding is an `admin` operation, and the decider must be a
principal other than the requester. A `respond` credential asking for a permanent change is refused
with `403` and `"need":"admin"`; asking to delete a policy is refused the same way. Acknowledging
or closing a finding is `respond` and not `admin` because it is incident response on evidence the
store already holds — the same class of act as the temporary block a `respond` credential can
create, and weaker: it records a triage decision and cannot change any policy or configuration.

Marking a finding as expected is `admin`, because it keeps a detector silent about a client for weeks; a
leaked `respond` credential, or an agent misled by the names it reads, must not be able to do that.
Removing a mark only brings behaviour back into view, so `respond` is enough.

## Bootstrap: the first credential

The first credential is the only unauthenticated call that changes anything. Everything else that
answers without a credential is a read: `/healthz`, `/readyz`, `/api/v1/health/live`,
`/api/v1/health/ready` and `/api/v1/capabilities`. Issuing works exactly once, only while the
credential table is empty, and only from loopback:

```
$ docker compose -p aegis-dns exec -T aegisd aegisctl token create --agent-id bootstrap --scope admin
{
  "token_id": "tok_…",
  "secret": "…",
  "agent_id": "bootstrap",
  "scopes": ["read", "respond", "admin", "evidence"]
}
```
*Complete: those four fields are the whole object; `aegisctl` prints it indented, as shown. A
credential minted with a lifetime carries one more field, `expires_at`, and the issue response has
no `created_at` — a creation time is reported by `aegisctl token list`, not here.*

Asked from anywhere else, the same call is refused — this is the guard, not an error to work around:

```
{
  "type": "about:blank",
  "title": "unauthenticated",
  "status": 401,
  "detail": "bootstrap is allowed only from loopback while no credential exists"
}
```
*Abridged: the problem object also carries `instance`, `code`, `hint` and `request_id`; `aegisctl`
prints it indented.*

Save the secret immediately: it is returned once and no API returns it again. Keep it in a file
with mode 0600 and use it through `curl --config` or the `AEGIS_TOKEN` environment variable, never
on a command line — a token on argv is a token in the process table and in your shell history.

Two properties worth stating plainly, because both are easy to over-read from the flag name:

- the loopback rule covers **issuance only**. Once minted, the bootstrap credential is an ordinary
  `admin`+`respond` token with no source binding; it authenticates from any address that can reach
  the daemon. Treat it as root and rotate it as soon as a named admin credential exists.
- the bootstrap credential is not special-cased afterwards. It is revocable like any other, and
  revoking it is the right end state.

## Minting a working credential

One credential per agent, with the narrowest scope that lets it do its job and a lifetime:

```
$ aegisctl token create --agent-id responder-1 --scope respond --ttl 24h \
    --description "incident response" --save-credentials
```

`--ttl` is what makes a credential temporary; without it the credential does not expire. A
`respond` credential is further bounded per policy: `ttl` on the policy body, capped by the
daemon's `-max-temp-ttl` (24h by default), and `incident_id` is mandatory.

`--save-credentials` writes the secret to `~/.config/aegis/credentials.json` (0600), which
`aegisctl` reads when no `--token` or `AEGIS_TOKEN` is given. That file is a credential: it belongs
to one operator on one host, not in a repository or an image.

## A permanent change needs two people

A permanent policy is created by one `admin` credential and only becomes live when a **different**
`admin` credential approves it. `aegisctl` has no approval verb, so this leg is the REST API; the
token comes from the environment, never from an argument:

```
# as admin-a: create the change — it lands in pending_approval, not in the live set
$ aegisctl policy create --file policy.json
{
  "id": "pol_…",
  "state": "pending_approval"
}

# find the approval id
$ curl -sS -H "Authorization: Bearer ***" \
    'http://127.0.0.1:8080/api/v1/approvals?state=pending&limit=10'
{"approvals":[{"id":"apr_…","action":"policy.create","requested_by":"admin-a", …}]}

# as admin-b (a different credential): decide it
$ curl -sS -X POST -H "Authorization: Bearer ***" -H 'Content-Type: application/json' \
    -d '{"approve":true,"reason":"reviewed"}' \
    http://127.0.0.1:8080/api/v1/approvals/apr_…/decide
# 200 OK; the decided approval is in the response body
```
*Abridged: the policy object also carries `spec`, `version`, `enforcement`, `created_at`,
`created_by` and `expires_at`; `spec` holds `name`, `rules`, `mode` and `priority`, plus
`description` when one was given and `client_ids` only when the policy is scoped. A permanent
policy reports `expires_at` as the zero instant `0001-01-01T00:00:00Z`. An approval object carries
`id`, `action`, `object_type`, `object_id`, `requested_by`, `requested_at`, `expires_at`, `state`
and `decided_at`, and gains `decided_by` and `reason` once it is decided; a pending approval reports
`decided_at` as the zero instant, and no approval carries `created_at`. The listing is a page:
`{"approvals":[…]}` plus `next` only when more rows follow the page — a page that is full and also
last carries `approvals` alone, so one pending approval under `limit=10` is `approvals` and nothing
else. `next` is the `id` of the page's last row; send it back as `cursor` for the following rows.

A temporary policy reports `state` as `expired` from the moment its `expires_at` deadline passes:
the state is derived when you read it, so an `active` value with a deadline in the past is not
something this build produces, whether or not a sweeper has rewritten the row.

Enforcement is a step behind that. The compiled rule carries no expiry window — the deadline lives
on the policy, not on the rule — so the resolver keeps applying an expired policy's rules until
the expiry sweep publishes the generation that drops them. The gap is bounded by
`limits.expiry_sweep_interval` (one minute by default, `-expiry-interval`), and it is a real
window, not a rounding of one: `GET /api/v1/policies/{id}` can read `state: "expired"` while
`dig` still answers with the rule. Measured on a build of this tree with a four-second temporary
policy: at 0.12 s past the deadline the state read `expired` and the name still answered
`NXDOMAIN`, and at the default cadence it was still answering 55 s later; with
`-expiry-interval 3s` the same policy blocked at 1.07 s past the deadline and answered normally
at 2.07 s, so the window follows the sweep interval and a longer interval means a longer window.

So read `state` for the policy's lifecycle, and read the **publication** for enforcement. The
frame that ends it is `policy.published` with `cause: "expiry"`: it carries the generation that
dropped the rules. `policy.expired` is not that frame. It is announced before the republication
is attempted, and its `generation` is the generation the policy's own enforcement stamp last
recorded — a publish writes it to the policies that are active when it runs, a policy test to the
one it exercised — not the table that is live and not the table it is leaving. A policy that no
publish has stamped reports `0` there, even though the publication carrying its rules landed and
those rules are being applied: the create and approve paths write zero, and a publish stamps only
what is already active when it runs. Measured on the
same build with `-expiry-interval 2s` and no policy test: `policy.published {generation: 1,
rules: 1, cause: "apply"}` landed at creation, the name still answered `NXDOMAIN` at 1.04 s past
the deadline while `policy.expired` reported `generation: 0`, and by 2.04 s the name answered
normally and `policy.published {generation: 2, rules: 0, cause: "expiry"}` had landed. Test the
policy first and the same frame reports the generation the test observed: at 1.44 s past the
deadline it carried `generation: 1` with the name still `NXDOMAIN`, and the dropping publication
landed 27 ms later.
Treat `policy.expired` as the announcement that a policy is due to stop being enforced and quote
the dropping publication's generation as the moment a name stopped being blocked; if the
publication never lands, the rules are still applying, which is the safe direction but not an
end.

The order is by `id`, and ids are random, so page order is not creation order — do not read the
listing as a chronology. The decide response body is the decided approval. (The audit listing pages
by a different rule; the audit block below names it.)*

The same credential that requested the change cannot approve it:

```
{
  "status": 400,
  "detail": "an approval must be decided by a principal other than the requester",
  "hint": "have a different principal decide this request"
}
```
*Abridged: the problem object also carries `type`, `title`, `instance`, `code` and `request_id`.*

That refusal is recorded in the audit chain as `approval.decide` / `denied` with the requester's
`actor_id` and `token_id`, so a refused self-approval is a fact an auditor can find, not a silence.

## Rotation without a gap

Rotate on a schedule, and immediately when a credential may have leaked. The order matters: mint,
move the consumer, then revoke.

```
# 1. mint the replacement under the same agent id and scope
$ aegisctl token create --agent-id responder-1 --scope respond --ttl 24h --save-credentials
# 2. point the consumer at the new secret and prove one call works
$ AEGIS_TOKEN=<new> aegisctl policy list --limit 1
# 3. revoke the old credential by id, not by agent id — agent ids are not unique
$ aegisctl token list --agent-id responder-1        # note both token_ids and created_at
$ aegisctl token revoke tok_…
```

Revocation takes effect on the next request, on every transport, including an MCP stdio session
that is already open — the credential is resolved per call, not cached at session start. The
refusal names the instant:

```
{
  "status": 401,
  "code": "unauthenticated",
  "detail": "credential revoked at 2026-12-09T01:16:19Z"
}
```
*Abridged: the problem object also carries `type`, `title`, `instance`, `hint` and `request_id`.*

Expiry behaves the same way and names its own instant (`"credential expired at …"`).

Verify a revocation yourself rather than assuming it: make one call with the revoked secret and
read the `401`. Do not expect to find that call in the audit chain — see the limitation below.

## Recovery when no admin credential is left

If at least one `admin` credential survives, this is not a recovery: mint from it as above and
revoke the rest.

If none survives, the service will not bootstrap on its own, because bootstrap requires an **empty**
credential table. The supported path is to empty it deliberately, with the daemon stopped and the
state backed up first. Neither image has a shell or a `sqlite3` binary, so the file is worked on
through the offline half of `aegisctl`: `aegisctl store …` opens the database directly, inside the
container the database lives in and as the same non-root user the daemon runs as. Nothing has to be
installed on the host, and no image beyond the ones this stack already runs is needed.

The commands below use the shipped project name `aegis-dns` and the shipped state file path
`/var/lib/aegis-dns/aegis.db`; use whatever project name you started your stack with. That path
lives inside the `aegis-state` volume and has no host path, which is why the file is reached
through a container in this stack rather than through `/var` on the host.

```
# 1. stop the daemon so nothing is writing while the file is examined
$ docker compose -p aegis-dns stop aegisd

# 2. copy the state. The copy is taken by SQLite, not with cp: the database runs in WAL mode,
#    so aegis.db, aegis.db-wal and aegis.db-shm are three files and only one of them is the
#    database. A cp of the main file while a committed transaction is still in the log gives a
#    file that opens cleanly and has lost its last writes.
$ docker compose -p aegis-dns run --rm --no-deps --entrypoint /usr/local/bin/aegisctl aegisd \
    store backup --db /var/lib/aegis-dns/aegis.db \
                 --to /var/lib/aegis-dns/backups/aegis-$(date -u +%Y%m%dT%H%M%SZ).db
{"db":"/var/lib/aegis-dns/aegis.db","backup":"/var/lib/aegis-dns/backups/aegis-…Z.db","bytes":159744}

# 3. check the copy before relying on it: SQLite's own verdict, and the row counts that say
#    whether it is the store you think you copied
$ docker compose -p aegis-dns run --rm --no-deps --entrypoint /usr/local/bin/aegisctl aegisd \
    store check --db /var/lib/aegis-dns/backups/aegis-…Z.db
{"db":"/var/lib/aegis-dns/backups/aegis-…Z.db","integrity":"ok","tokens":2,"policies":1,"queries":1,"audit":4}

# 4. empty the credential table — tokens and nothing else
$ docker compose -p aegis-dns run --rm --no-deps --entrypoint /usr/local/bin/aegisctl aegisd \
    store purge-credentials --db /var/lib/aegis-dns/aegis.db
{"db":"/var/lib/aegis-dns/aegis.db","deleted":2,"remaining":0}

# 5. start it again and bootstrap from loopback, exactly as the first time
$ docker compose -p aegis-dns start aegisd
$ docker compose -p aegis-dns exec -T aegisd aegisctl ready
{
  "status": "ready",
  "checks": {
    "generation_loadable": "ok: generation 2",
    "store_migrated": "ok: schema 8",
    "token_issuable": "ok"
  }
}
$ docker compose -p aegis-dns exec -T aegisd aegisctl token create --agent-id bootstrap --scope admin
{
  "token_id": "tok_…",
  "secret": "…",
  "agent_id": "bootstrap",
  "scopes": ["read", "respond", "admin", "evidence"]
}
```
*Complete: those four fields are the whole object; `expires_at` is present only when a lifetime was
requested.*

The credential that was emptied is dead, and says so; the record of who held it is not:

```
$ docker compose -p aegis-dns exec -T -e AEGIS_TOKEN=<the purged secret> aegisd aegisctl token list
{
  "type": "about:blank",
  "title": "unauthenticated",
  "status": 401,
  "detail": "unknown credential"
}
$ docker compose -p aegis-dns exec -T -e AEGIS_TOKEN=<the new secret> aegisd aegisctl audit list --limit 1
{
  "entries": [
    {
      "seq": 5,
      "actor_id": "bootstrap",
      "action": "token.issue",
      "object_id": "tok_…",
      "outcome": "allowed",
      "reason": "bootstrap: no credential existed"
    }
  ],
  "next": "5"
}
```
*Abridged: the audit entry also carries `id`, `at`, `actor_kind`, `token_id`, `remote_addr`,
`transport`, `scope`, `route`, `method`, `object_type`, `prev_hash` and `hash`; a field the entry
has nothing to say about it is left out of the object rather than shown empty. The response is a
page, not a bare array: `next` is the last returned row's `seq`, standing in for the next page's
cursor, and it is present whenever the page came back as full as `--limit` asked for — a final full
page looks the same, so a follow-up call with it returns the next older rows or none. On a chain of
two rows, `--limit 1` returns `entries` and `next` and `--limit 50` returns `entries` alone. The
problem object shown here also carries `instance`, `code`, `hint` and `request_id`.*

The two listings really do page differently, and this one is the looser of the two: audit carries
`next` whenever the page is as full as the limit asked for, so a follow-up on a final full page
answers `{"entries":[]}` rather than carrying no `next` at all. An approvals page carries `next`
only when a row follows it. Do not page one of them with the other's rule.

The three-file hazard, and what these commands do about it. A database that has taken its first
writes can sit as `aegis.db` at 4096 bytes beside a 461472-byte `aegis.db-wal`: the main file alone
holds a header and one page with no tables in it, and every credential and audit row is in the log.
A `cp aegis.db` there copies 4 KB of nothing useful and runs cleanly, which is exactly the failure
that looks like a success. `store check` names it:

```
$ cp aegis.db /tmp/mainonly.db
$ aegisctl store check --db /tmp/mainonly.db
{"code":"store_failed","detail":"storage: count tokens: SQL logic error: no such table: tokens (1)","ok":false}
```

There is no table to count because the copy never opened the log: the 4 KB file opens as a valid but
empty database — a header and a blank page — rather than as a smaller copy of the real one.
`store backup` and `store purge-credentials` both checkpoint the write-ahead log back into
`aegis.db` before they report, and `store backup` makes its copy with `VACUUM INTO`, which reads one
consistent snapshot through whatever is in the log. So the backup is a single complete file — the
159744 bytes above, with no `-wal` and no `-shm` beside it — and after a successful purge the main
file alone holds the deletion, with the log gone. That is what makes the copy a restore instead of a
gamble; `store check` is how you confirm it, because `"integrity":"ok"` is SQLite's own answer and
not a file-size guess. `store check` reads without writing, so the act of checking a backup does not
change it and works on a read-only mount.

To put a backup back, stop the daemon and restore through the same offline path:

```
$ docker compose -p aegis-dns stop aegisd
$ docker compose -p aegis-dns run --rm --no-deps --entrypoint /usr/local/bin/aegisctl aegisd \
    store restore --db /var/lib/aegis-dns/aegis.db --from /var/lib/aegis-dns/backups/aegis-…Z.db
{"db":"/var/lib/aegis-dns/aegis.db","integrity":"ok","tokens":2,"policies":1,"queries":1,"audit":4}
$ docker compose -p aegis-dns start aegisd
$ docker compose -p aegis-dns exec -T aegisd aegisctl ready
{
  "status": "ready",
  "checks": {
    "generation_loadable": "ok: generation 2",
    "store_migrated": "ok: schema 8",
    "token_issuable": "ok"
  }
}
```

The restored store is the one that was copied, not a plausible-looking empty one: the two credentials
minted before the purge authenticate again, and the one minted after it does not exist.

`store restore` checks the copy before it touches the live file, writes through a temporary name and
a rename so what sits at that path is never half of each, and removes the replaced database's `-wal`
and `-shm` before the rename. That order is not housekeeping: a log written by one database left
beside another's main file is replayed on the next start, which brings the old database back with an
`integrity_check` that still says ok.

`store backup` refuses a destination that already exists, and every `store` verb refuses an empty
`--db`: opening a path that is not there would create a schema-less file, and the next daemon start
would migrate it into a plausible-looking empty store.

What survives: policies, feeds, the query log, the audit chain, the published generations. What is
lost: the credential rows themselves, which is the point — every token in the dump is dead the
moment the table is empty. The audit chain still holds who held what and when, because those rows
are in `audit_log`, untouched.

Do not delete the database file, and do not regenerate the token pepper. The pepper is mixed into
every token digest, so a daemon started with a different pepper refuses every credential minted
under the old one with `401` and `"detail":"credential does not match"` — the row is still there and
the digest it holds no longer matches. `unknown credential` is a different refusal under a different
condition: no row carries that credential's prefix at all, which is what a credential minted after
the backup you restored gets, and what every credential gets once the table has been emptied.
Either way a new pepper turns a rotation into an outage, so change it only if you are reissuing
every credential afterwards.

## What is recorded, and the one hole in it

The audit chain (`GET /api/v1/audit`, `GET /api/v1/audit/verify` → `"intact":true`) records every
*mutating* attempt and every *authorization* refusal: who, which token id, which transport, which
address the socket reported, the outcome, and the link to the previous row.

The address is what the process observed, and only that. A REST or Streamable-HTTP call records the
peer address from the accepted connection; `X-Forwarded-For`, `X-Real-IP` and `X-Client-Tag` are
caller claims and are never substituted for it. An MCP call over stdio has no peer, so its rows
carry `remote_addr: "stdio"`; a row written by system work with no peer omits the field entirely
rather than writing a placeholder address. Removing a once-defaulted loopback address from that
path is what makes a `172.17.0.1` MCP caller record `172.17.0.1` instead of a loopback address the
process invented, and a stdio session record the label `stdio` instead of an address.

It does **not** record authentication failures. An expired or revoked credential is refused with a
precise message and leaves no row behind:

```
$ AEGIS_TOKEN=<expired> aegisctl policy list
{
  "status": 401,
  "code": "unauthenticated",
  "detail": "credential expired at …"
}
$ aegisctl audit list --limit 1        # same head sequence as before the attempt
```
*Abridged: the problem object also carries `type`, `title`, `instance`, `hint` and `request_id`;
the audit listing is unchanged, so only its identity is noted above rather than a body.*

So "is someone still trying the dead credential" cannot be answered from the chain, and there is no
other record to answer it from: at any `-log-level` the daemon writes no line per request and no
line per refusal. A `401` therefore leaves nothing behind — not an audit row, not a log line, not a
counter — so a credential brute force is invisible to this build. It has to be seen where the
request arrives, and on the stock stack that is the host's network, not a proxy.

What the shipped compose file exposes. It publishes the management plane as
`"${AEGIS_API_PORT:-8080}:8080"`. A short-form mapping with no host address binds the port on every
host interface, IPv4 and IPv6, so a stock stack answers `/api/v1/*` from anything that can reach the
host unless a firewall in front of it says otherwise. The file ships no reverse proxy: its two
services are the resolver and `aegisd`, and nothing sits between a caller and either. It also
applies no rate limit to authentication — there is no throttle in the request path, and the one
rate-limit setting the product carries (`rate_limit_rps`, in the resolver's configuration file)
gates nothing in this build. A run of two hundred requests carrying a bad credential was answered
`401` two hundred times, with nothing throttled and nothing slowed. An unauthenticated caller can
therefore guess as fast as the network allows, and every guess is refused and forgotten.

So the proxy advice applies only once a proxy has been deployed, and the stock stack has none. On
that stack the routes that do apply are the host's: capture the published port —
`tcpdump -ni any tcp port 8080`, or the equivalent on your platform — and count `401`s on
`/api/v1/*` per source address, or let the host firewall log the connections and read addresses and
rates out of that. Treat a burst from one address as the signal. A reverse proxy's access log is
the cheapest of the three to read and becomes the first place to look once you have put one in
front of `:8080`; `docs/building.md` has a shape for it, though the one it works through is the
dashboard's listener, which the shipped stack leaves off (`-web-addr` is empty). The cheapest
exposure cut needs no proxy at all: change the mapping to
`"127.0.0.1:${AEGIS_API_PORT:-8080}:8080"` and only loopback callers reach the daemon. On a stack
started from the shipped compose file there is no `/mcp` to watch either: MCP is a separate
listener, `-mcp-addr` is empty, the path answers `404`, and `mcp_tools` in `/api/v1/capabilities` is
empty.

An audit row per failed authentication was considered and rejected. The write would be one an
unauthenticated caller can trigger as often as it likes, which makes the chain — the record that has
to stay worth verifying — a flooding target, and puts a database write behind every guess. Refusing
without writing keeps a failed guess from costing the record anything; a bounded version (one row
per source address per interval) is the shape a fix would take, and this build has neither.

If you are incident-responding with a `respond` credential, this also means a refused attempt of
your own will not appear in the record you are building.

## Known limits of this build, as they touch credentials

- A client-scoped policy needs the management daemon to know which client tags exist. It takes that
  from the resolver's own configuration file: start `aegisd` with
  `-resolver-config=/etc/aegis/resolver.json`, which the shipped compose file does. Without the
  flag an unscoped policy publishes normally and a scoped one is refused with a message naming the
  flag - never accepted and quietly widened. With it, `client_ids` on a policy names **binding ids**
  — the `id` of a `clients[]` entry, never its `tag` — and each id is compiled to the tag its
  binding produces. An id no binding declares is a `422` naming the id and the ids that do exist,
  so a tag offered where a binding id belongs is refused rather than accepted:
  `"guest" is not a client id any clients[] binding declares; this deployment binds "example-lan",
  "example-guest"`. A binding id is limited to letters, digits, `-`, `_`, `.` and `:`: a comma is
  refused when the file loads, because a policy's `client_ids` are stored comma-joined and an id
  containing one could never be named back. The file is read once at start-up: change the resolver's
  `clients[]` and restart the management daemon, or the two will disagree until you do.
- Scoping is by tag, and a tag can be shared. Each named id is compiled to the tag its binding
  produces, and the compiled rule enforces on the tag — so every client whose binding carries
  that tag is covered, not only the clients the policy named. Two desks on one guest tag are
  one scope. The surfaces that say so: the create, temporary-create, update and
  pending-approval responses carry `client_tags` (one row per named id with the tag it maps
  to), and the impact preview carries `client_coverage` — for each tag the candidate compiles
  to, the clients that tag covers, with the true count beside a capped list. Judge a
  containment by those lists, not by the ids the request spelled: an approval made against a
  narrower understanding of the scope than the one enforced is the risk the lists exist to
  close.
- The `clients[]` block the shipped `deploy/config/resolver.json` carries is an example, not a
  configuration: two bindings on documentation ranges — `192.0.2.0/24` as binding `example-lan`
  carrying tag `lan`, `198.51.100.0/24` as binding `example-guest` carrying tag `guest` — so that a
  fresh stack starts with a tag universe rather than refusing every scoped policy. A scoped policy
  names the binding id, so on a stock stack `"client_ids":["example-guest"]` is accepted and
  `"client_ids":["guest"]` is refused with the `422` above. Replace the bindings with your own ids,
  tags and prefixes. Deleting them all is not a way to switch scoping off: a file with no binding
  carrying a tag makes the management daemon refuse to start (`defines no clients[] bindings:
  without one no source can carry a tag, so a scoped rule could never fire`), because a daemon that
  started anyway would accept scopes it could never enforce. That refusal is deliberate; to run
  without client scoping, leave `-resolver-config` off, and a scoped policy is then refused rather
  than widened.
- The dashboard (`-web-addr`) is read-only and carries no credential of its own: anything that can
  reach the port reads policies, queries and the audit log without a `read` token. Keep it on
  loopback, or put an authenticating proxy in front of it, as `docs/building.md` describes.
- The query log crosses the data-plane boundary with the client address on it. The resolver
  sends one JSON record per answered query over the local query-log socket
  (`AEGIS_QUERY_LOG_SOCKET`), and that record carries `client_ip` — the peer the socket
  observed — whether or not the source matched a `clients[]` prefix. A tagged source produces
  `{"client_id":"gateway","client_tag":"gw","client_ip":"127.0.0.1",...}`; an unmatched one produces
  `{"client_ip":"127.0.0.2",...}` with no id and no tag. So the address **does** leave the resolver
  process: it crosses the local socket into the management plane, where the receiver parses it
  and the drain turns it into a stored row.
  What the durable row keeps is narrower. The stored row
  (`GET /api/v1/queries`, `aegisctl query list`) carries `client_id` and `client_tag` when a
  binding matched the source, and empty client fields when none did; the address itself is not
  written to the database. That is the real split: **the socket record names the address; the
  stored row does not.** Client-level evidence is therefore answerable from the log —
  "client `tv` asked for this name 40 times" via `GET /api/v1/queries?client_id=tv`, or the
  same field out of `aegisctl query list` — and the stats endpoint narrows the same window by
  either spelling: `?client_id=tv` or `?client_tag=media` (the binding's tag), with an
  unknown client answering zeros rather than everyone's traffic.
