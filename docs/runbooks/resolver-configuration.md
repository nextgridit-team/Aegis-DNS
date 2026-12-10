# Configuring the resolver on a single node

This is the supported configuration for one host running an `aegis-dns` resolver and an `aegisd` management process as a non-root user, the
management process publishing policy into a directory the resolver polls. Multi-node deployment, encrypted upstreams and DNSSEC are outside
this release and refused at start-up rather than silently ignored.

## The two configuration surfaces

| process | how it is configured | what to look after |
|---|---|---|
| `aegis-dns` (resolver) | one JSON file, passed with `-config <path>` | `resolver.json`, mounted read-only |
| `aegisd` (management) | command-line flags only; no config file | the flags below, plus `AEGIS_TOKEN_PEPPER` |

The flags that matter are `-addr` (API, default `127.0.0.1:8080`), `-web-addr` (dashboard), `-db` (its SQLite file),
`-snapshot-dir`, `-token-pepper` (or the environment variable of the same name) and `-log-level`. `-snapshot-dir` must be
the directory the resolver polls: writable by `aegisd`, readable by `aegis-dns`.

## resolver.json: the keys and their defaults

Durations are Go durations (`500ms`, `2s`, `1h`). Validation runs before any listener binds and names the rejected field.

- **`snapshot`** — `dir` (`/var/lib/aegis-dns/snapshots`, must exist), `poll_interval` (`1s`, 100ms–1m), `max_candidates` (`8`), `max_bytes` (`67108864`)
- **`listeners[]`** — `name`, `address` (`:53`), `protocol` (`udp`/`tcp`; `dot` refused), `udp_size` (`4096`, 512–4096), `read_timeout`/`write_timeout` (`2s`), `max_tcp_queries` (`128`)
- **`upstreams[]`** — `name`, `address` (`1.1.1.1:53`), `transport` (`udp`/`tcp`; `tls` refused), `pool_size` (`4`), `timeout` (`2s`, 100ms–10s), `weight` (`1`), `enabled` (`true`), one enabled at least
- **`routes[]`** — `id`, `upstreams` (each must exist and be enabled), optional scopes `clients` (tags), `zones`, `qtypes`
- **`clients[]`** — `id`, `tag`, `prefixes` (CIDR or bare address); up to 16 distinct tags
- **`cache`** — `max_entries` (`100000`), `min_ttl` (`5s`), `max_ttl` (`1h`, ≥ `min_ttl`), `negative_ttl` (`60s`)
- **`limits`** — `max_inflight` (`4096`), `drain_timeout` (`5s`), `event_sink_size`/`log_sink_size` (`8192`), `heartbeat_interval` (`5s`)
- **`log`** / **`dns`** — `level` (`info`), `format` (`json`/`text`), `file` (empty = stderr); `query_log_socket` (`/run/aegis/querylog.sock`), `verify_socket` (`/run/aegis/verify.sock`), empty disables that channel

Common failures are refused before anything binds, naming the field: `aegis-dns: config: invalid snapshot.poll_interval 50ms: must be in [100ms, 1m]`, or `aegis-dns: config: invalid routes[0].upstreams "nowhere": names no existing, enabled upstream`.

`limits.expiry_sweep_interval` is in the schema and passes validation here, but the resolver does not read it: it is the default behind `aegisd`'s `-expiry-interval` flag and has no effect on this file.

`policy`, `auth` and `api` are in the schema too, with defaults, and they are not a way to configure this process either: the resolver refuses to start if any of them differs from its default, naming the section (`aegis-dns: config: api differs from the default, but the REST/MCP surface is not implemented in this build`). Leave them out of a resolver file; the management plane takes the values it uses from flags.

## A minimal file that works

```json
{
  "snapshot": {"dir": "/snapshots", "poll_interval": "1s"},
  "listeners": [
    {"name": "dns-udp", "address": "0.0.0.0:53", "protocol": "udp", "udp_size": 1232, "read_timeout": "2s"},
    {"name": "dns-tcp", "address": "0.0.0.0:53", "protocol": "tcp", "udp_size": 1232, "read_timeout": "2s"}],
  "upstreams": [{"name": "primary", "address": "1.1.1.1:53", "transport": "udp", "pool_size": 4, "timeout": "1s"}],
  "routes": [{"id": "default", "upstreams": ["primary"]}],
  "clients": [{"id": "c-staff", "tag": "staff", "prefixes": ["10.20.0.0/16"]}],
  "cache": {"max_entries": 10000, "max_ttl": "1h", "negative_ttl": "60s"}
}
```

Start it, then read the process's own inventory instead of assuming it is healthy. Bridging and host networking are not
the same problem. A bridge container needs no capability at all to bind :53, however non-root the user is: Docker
lowers `net.ipv4.ip_unprivileged_port_start` to 0 inside the container's network namespace, so the container's own
sysctl is already 0 rather than the host's. This is the shape `docker-compose.yml` ships, and on current Docker even
`--cap-drop ALL` with nothing added binds, which is what the example below does. `docker-compose.yml` still grants
`NET_BIND_SERVICE` for runtimes that map it through, but a grant only helps if it reaches the process's effective set,
and `--cap-add` alone does not do that for a non-root user: at uid 65532 it leaves the capability in the bounding set
and out of both permitted and effective (`CapPrm: 0, CapEff: 0`). It is not what makes a bridge deployment work, and
it is not a way out of the case next: where a runtime does not lower that sysctl, a non-root user is in the same
position as under host networking.

Host networking has no such default: the namespace carries the host's sysctl, the non-root user holds no privilege for
a privileged port, and start-up fails with `listen udp :53: bind: permission denied` — with or without that capability
grant. `--sysctl net.ipv4.ip_unprivileged_port_start=0` is refused exactly there (`sysctl
"net.ipv4.ip_unprivileged_port_start" not allowed in host network namespace`). A host-network deployment therefore
needs a host-level setting — the sysctl on the host, or a high port with a redirect. The shipped config binds `:53`,
which is `[::]` and covers both socket families, so a published port reaches it without changing the listener address.

```
$ docker run -d --name aegis-dns --cap-drop ALL \
    -p 127.0.0.1:53:53/udp -p 127.0.0.1:53:53/tcp \
    -v "$PWD/config:/config:ro" -v /var/lib/aegis-dns/snapshots:/snapshots:ro \
    aegis-dns-resolver:dev -config /config/resolver.json
$ docker logs aegis-dns 2>&1 | grep '"msg":"serving"'
{"time":"2026-12-09T02:03:13.415377258Z","level":"INFO","msg":"serving","instance":"c8cc8ea05e65","generation":0,"ready":true,"published":true,"listeners":"[[::]:53 [::]:53]","listener_count":2,"upstream_count":1,"route_count":1,"route_misses":0,"client_bindings":1,"client_tags":1,"client_scopes":"none","route_scopes":"unscoped=default","cache_max_entries":10000,"cache_min_ttl":"5s","cache_max_ttl":"1h0m0s","cache_negative_ttl":"1m0s","log_level":"info","poll_interval":"1s","config":"config{snapshot:/snapshots listeners:2 upstreams:1}"}
$ dig @127.0.0.1 -p 53 example.com A +noall +answer
example.com.		262	IN	A	172.66.147.243
example.com.		262	IN	A	104.20.23.154
$ dig @127.0.0.1 -p 53 example.com A +noall +answer
example.com.		260	IN	A	172.66.147.243
example.com.		260	IN	A	104.20.23.154
```

`aegis-dns-resolver:dev` is the tag `docker compose build resolver` produces unless `AEGIS_TAG` is set. That `serving`
line is what the process believes it is running: listeners in config order, upstream and route counts, client bindings
and tags, cache and poll values in force. The addresses and TTLs printed are the upstream's answer at capture time and
will differ on another day; what the pair shows is the second `dig` answering a lower TTL — the cache at work.

## Upstream pools and routes

An upstream is a name, an address and a pool of `pool_size` concurrent exchanges with its own `timeout`. Route members are
tried in the order listed, and a member that times out costs one `timeout` before the next is tried. `weight` is accepted and
validated but does not influence selection in this release, so list your preferred upstream first. A route matches on client
tag, zone suffix and qtype; first match wins and there is no fall-through — a name only a scoped route can serve never
quietly gets the default route, and with every listed member dead it is SERVFAIL — but only after each member has cost
one `timeout`, so a route with three members takes up to three timeouts to fail. Routes agreeing on all three
scopes, or scoped to a tag no `clients[]` entry produces, are refused.

## Client scopes and tags

`clients[]` maps addresses to a tag, and the tag is the policy identity. The most specific prefix wins. The one binding
refused is an identical prefix in two client entries — `an identical prefix cannot resolve to two tags` — so plan one
prefix per department, and do not expect to hang a second tag on a prefix already claimed: different prefixes of the
same length on different tags load fine. Several entries may share one tag. A source matching no prefix carries no tag:
unscoped rules apply to it, tag-scoped ones do not, and the recorded query entry simply has no `client_tag` field —
it is omitted when a tag did not apply, not written as an empty string. Behind a forwarder or NAT
every client appears as the forwarder's address, so place the resolver where it sees real client addresses if that matters.

### What identity a decision and an audit row carry

A decision is made on the source address the resolver's socket reports, mapped to a tag by
longest-prefix match against `clients[]`. There is no second source of identity in this build:
client-supplied metadata changes nothing. Measured on a resolver whose `clients[]` held
`host-gateway 172.17.0.1/32 tag gw`, `bridge-net 172.17.0.0/24 tag bridge`,
`loopback 127.0.0.1/32 tag loop` and `guest-net 198.51.100.0/24 tag guest`:

```
$ dig @127.0.0.1 -p 19553 a1.example.com A +short     # published port
$ curl -s 'http://127.0.0.1:8080/api/v1/queries?limit=1'
  row: name=a1.example.com client_tag='gw' client_id=''
```

The query arrived at the resolver from `172.17.0.1` — the `docker0` gateway — not from
`127.0.0.1`, so the `/32` binding for `172.17.0.1` matched and the loopback binding did not. The
client's own address does not survive a published port. Longest-prefix resolution is otherwise
correct: `172.17.0.1/32` (`gw`) beats `172.17.0.0/24` (`bridge`) for the gateway, and other
containers on that bridge match `bridge`. A scoped rule follows the resolved tag: with a
`clients[]`-scoped rule for `example.com` enforced, the `gw` source got NXDOMAIN while the bridge
source got NOERROR on the same name at the same time.

```bash
# a forwarded header is a claim, not an observation — it changes neither the verdict nor the row
curl -s -X DELETE "http://127.0.0.1:8080/api/v1/policies/pol_x" \
  -H 'Authorization: Bearer ***' \
  -d '{"confirm": true}' \
  -H 'X-Forwarded-For: 198.51.100.5' -H 'X-Real-IP: 198.51.100.5' -H 'X-Client-Tag: guest'
# -> 403 (the credential is read-only); the audit row records remote_addr=172.17.0.1, the peer
# A delete is refused for a missing body before the credential is even checked, and that refusal
# writes no row — measured: 422 "send {\"confirm\": true} to delete a policy", audit count unchanged.

dig @127.0.0.1 -p 19553 +subnet=198.51.100.5 example.com A
# -> decided on the peer (client_tag='gw'), the EDNS Client Subnet is ignored
```

The same holds for the management plane's audit chain and for MCP: the recorded address is the
peer the socket observed, never a header. On the stdio transport there is no peer, and the record
says `stdio` rather than naming an address. When no address was observed at all the field is
omitted, not filled with a placeholder.

A forwarder, a NAT or a published port collapses every client behind it into one peer, and
therefore into one tag: a scoped responder can say that tag was refused this name, never that a
particular client was. Per-client policy needs the resolver to be the address the client actually
talks to — host networking, or a container bound to a LAN interface with the client subnets routed
straight to it — plus a `clients[]` prefix for each client subnet. No source-preserving forwarder
(transparent proxy, PROXY protocol) exists in this tree; nothing here reconstructs a client address
from a header.

## Applying a policy without a restart

A permanent `enforce` policy is created pending, and only a second principal can approve it; the approval publishes a
new generation into the snapshot directory, and the resolver adopts it on its next poll. These commands run against the
shipped `docker-compose.yml` — resolver on 53, management API on `127.0.0.1:8080` — with the names and the loopback
bootstrap path that stack uses.

```bash
# 1. admin credential: minted inside the aegisd container, never baked in
bash deploy/bootstrap.sh --token-file ./admin.json
TOKEN=$(python3 -c 'import json;print(json.load(open("admin.json"))["token"])')
API=http://127.0.0.1:8080        # AEGIS_API_PORT, if you published another port
DNS_PORT=53                     # AEGIS_DNS_PORT, if you published another port

# 2. a second principal: dual control is per principal, not per deployment
APPROVER=$(docker compose exec -T -e AEGIS_TOKEN="$TOKEN" aegisd \
  /usr/local/bin/aegisctl token create --agent-id approver --scope admin \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["secret"])')

# 3. author the policy; an enforce policy comes back state=pending_approval
ID=$(curl -s -X POST "$API/api/v1/policies" \
  -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"runbook-example","mode":"enforce","priority":10,
       "rules":[{"pattern":"ads.example.test","match":"subdomains","action":"nxdomain"}]}' \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')

# 4. find its approval and decide it as the other principal
APR=$(curl -s "$API/api/v1/approvals?state=pending" -H "Authorization: Bearer $TOKEN" \
  | python3 -c 'import json,sys;print([a["id"] for a in json.load(sys.stdin)["approvals"] if a["object_id"]==sys.argv[1]][0])' "$ID")
curl -s -X POST "$API/api/v1/approvals/$APR/decide" \
  -H "Authorization: Bearer $APPROVER" -H 'content-type: application/json' \
  -d '{"approve":true}'

# 5. allow one poll_interval, then query the published port
sleep 2
dig @127.0.0.1 -p "$DNS_PORT" ads.example.test A +noall +comments
dig @127.0.0.1 -p "$DNS_PORT" example.com A +noall +answer
```

Expect: a `201` from step 3 carrying the new policy `id` and `"state":"pending_approval"`; from step 4 the approval
with `"state":"approved"` and `"decided_by":"approver"`; `ads.example.test` answering `status: NXDOMAIN` from the local
rule without an upstream exchange; and `example.com` — which the rule does not mention — forwarded to the configured
upstream and answered as that upstream answers it (with the shipped `1.1.1.1:53`, its ordinary public records). Publishing
a rule set identical to the one already serving answers `"unchanged":true` and writes no generation.

## What the cache does, as measured

The policy decision is taken **before** the cache is consulted: a name is served from the cache only if the generation now in force still allows it, so a block applies to the next query, not when the cached TTL runs out. That holds for the name a rule matches; it does not reach a target a cached alias points at, which the next section measures. Measured: a name warmed to 59 and re-asked 1.2 s later returned 58, a block was published, and the next query returned NXDOMAIN with 56 s of TTL still to run.

Record TTLs are bounded into `[cache.min_ttl, cache.max_ttl]`; a negative answer is held for `cache.negative_ttl`. The cache is memory only — empty after a restart, so the first queries afterwards go upstream again. Changing any `cache.*` value needs a restart, and a reload says so itself, quoting the section it did not apply: `{"level":"INFO","msg":"SIGHUP: config reloaded; these sections need a restart to take effect","requires_restart":"[cache.max_ttl]"}`.

## What a rule applies to: the queried name only

A rule is matched against the name in the question. The resolver does not look at the records an upstream puts in the answer, so it never re-checks a CNAME's target, or an address record's owner, against policy. **An allowed alias can therefore return a blocked name's addresses, and a block on a target does not stop that target being reached through an alias.**

Measured on the shipped resolver, with a stub upstream answering nothing but this chain, an `allow` rule on `permitted.example.test` and an `nxdomain` rule on `blocked.example.test` — both `exact` matches:

```
$ dig @127.0.0.1 -p 15534 permitted.example.test A
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
permitted.example.test. 4 IN CNAME blocked.example.test.
blocked.example.test.   4 IN A     203.0.113.7

$ dig @127.0.0.1 -p 15534 permitted.example.test AAAA
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
permitted.example.test. 4 IN CNAME blocked.example.test.
blocked.example.test.   4 IN AAAA  2001:db8::7
```

The same two commands repeated immediately were served from the cache — the same two records, `"from_cache":true` in the query log and no upstream exchange, TTL counting down — so the whole chain, the blocked target's address included, is cached under the queried name. **The cache entry belongs to the alias, so it keeps serving the blocked target's records for as long as its TTL runs** — up to `cache.max_ttl`, an hour by default.

A direct query for the target is blocked, as the rule says, and is answered locally without an upstream exchange (`"action":"nxdomain"`, no upstream exchange):

```
$ dig @127.0.0.1 -p 15534 blocked.example.test A
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
```

The block is taken ahead of the cache, so a name that was answering normally before the rule existed stops at once: in a run where the target was warm in the cache and a rule against it was then published, the next direct query answered NXDOMAIN with the positive cached entry still inside its TTL.

Publishing a further generation that adds an unrelated block left the alias answering the blocked target's `203.0.113.7` from cache (`"from_cache":true`, `"generation":2`, TTL down to 1); once that entry expired the next query went upstream again and returned the same chain with no `"from_cache"` field and a non-empty `upstream` under the same generation — the address still arrives, so it is not a cache artefact. Removing the rule on the target restored the direct answer on the next generation, with no restart:

```
$ dig @127.0.0.1 -p 15534 blocked.example.test A
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
blocked.example.test. 4 IN A 203.0.113.7
```

What this means for an operator:

- **A rule on the target is not protection for the alias.** If a permitted name can CNAME to a name you block — a shared CDN, a tracking domain fronted by a first-party host, a name you own — block the alias too, or block it instead. Check the answer chain of any alias you permit rather than assuming the target rule covers it.
- **Blocking the target does not revoke what clients already hold.** The resolver takes the decision afresh on every query, so a blocked *question* is refused at once; but a name a client has already resolved keeps its answer in that client's own cache until the record TTL expires, and nothing here can recall it. If a name must stop resolving immediately, block the name that is being asked, and expect already-answered clients to keep the answer for one TTL.
- **Publishing a block does not invalidate a cached alias answer.** The entry is stored under the queried name, and the queried name is still allowed, so it is served until it expires. A policy change empties no cache: only a restart does.

## Last-known-good and a refused snapshot

A newer file that cannot be loaded never displaces the generation already serving: the resolver keeps answering on the last generation that
compiled and logs at `WARN` each retry — once per `poll_interval`, while the file stays wrong:

```
{"level":"WARN","msg":"snapshot reload refused; previous generation still serving","generation":20,
 "error":"dns: snapshot-00000000000000000021.json format_version 3, want 2"}
```

The message carries the file name and the reason (`format_version`, a content-hash mismatch printing both hashes, a rule that fails to compile), so the failure is attributable. Two things to know before reading a log wall: it says "reload" for what is a background poll, and the `generation` printed is the one still serving, not the one refused. Fixing or removing the file ends the line; nothing was lost, so nothing needs restarting.

## Cold start with no policy snapshot

Three cases, all observed on the published image. **1. The directory does not exist.** Refuses to start, exit code 1, nothing bound:

```
$ docker run --rm -v "$PWD/config:/config:ro" <resolver image> -config /config/resolver.json
aegis-dns: config: invalid snapshot.dir "/snapshots": does not exist
```

Recovery: create the directory and mount it, then start. An empty directory is a legal state (case 2).

**2. The directory exists and is empty.** Serves at generation 0 with nothing to enforce: `"generation":0,"ready":true,"published":true`.
Every name is allowed because no policy was ever published — the one state where allow-on-nil is right, and not a fault.
Recovery is not a restart: publish a policy. Until then, the node resolves everything for everyone.

**3. The directory holds a file and the file is unusable.** The process starts and binds, `published` is `false`, and every
query gets SERVFAIL:

```
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL
{"level":"ERROR","msg":"no snapshot could be published; answering SERVFAIL until one loads", …}
{"level":"WARN","msg":"snapshot reload refused; previous generation still serving","generation":0,
 "error":"dns: snapshot-00000000000000000001.json is not a SnapshotFile: json: unknown field \"generation\""}
```

That is fail-closed and deliberate: policy exists and could not be loaded, so no name is claimed clean. Recovery: replace
the file with a valid generation, or remove it — after removal the next poll took the node to `NOERROR` with no restart.
The WARN wording is never more misleading than here: there is no previous generation, and it says there is.

## Restart behaviour

Policies, the generation number and any temporary rule's expiry live in the snapshot files, so they survive a restart of
either process. Restarting `aegisd` does not interrupt resolution — it is not on the answer path, it writes files.
Restarting the resolver costs up to `drain_timeout` of in-flight queries and empties the cache. After either, confirm from
the `serving` line that the generation is the one you expect.

## Publishing the resolver on another port

The resolver listens on 53 inside its container, from the `listeners` in `resolver.json`; the published port is the host
side of the mapping. In `docker-compose.yml` that is all `AEGIS_DNS_PORT` does — it fills in the host half of
`"${AEGIS_DNS_PORT:-53}:53/udp"` — and it is never passed into the container.

Passing it in is refused. Every `AEGIS_`-prefixed variable is treated as an override of a config field, and a variable
that names no such field fails start-up rather than being ignored, so the container stops before it answers anything:

```
$ docker run --rm -e AEGIS_DNS_PORT=5353 \
    ghcr.io/nextgridit-team/aegis-dns-resolver@sha256:b94e5425a767c1f26ab9455368f5b38a1abc149029018967343c3954c4af4966 \
    -config /etc/aegis/resolver.json
aegis-dns: config: invalid AEGIS_DNS_PORT "5353": names no overridable field in the schema
exit=1
```

The port belongs to the publish side, so move it there and leave the container's environment alone:

```
$ docker run -d --name aegis -p 127.0.0.1:25353:53/udp -p 127.0.0.1:25353:53/tcp \
    ghcr.io/nextgridit-team/aegis-dns-resolver@sha256:b94e5425a767c1f26ab9455368f5b38a1abc149029018967343c3954c4af4966 \
    -config /etc/aegis/resolver.json
$ docker logs aegis 2>&1 | grep -o '"msg":"serving".*"listeners":"[^"]*"'
"msg":"serving","instance":"65aa48b0667a","generation":0,"ready":true,"published":true,"listeners":"[[::]:53 [::]:53]"
$ dig +short @127.0.0.1 -p 25353 example.com A
104.20.23.154
172.66.147.243
```

The listener is still 53 in both lines; what changed is the port the host answers on. The instance id, the order of
those two addresses and the addresses themselves belong to that one capture of a public zone.

The container-side port is not an environment variable at all: it is the `listeners` list in `resolver.json`, and the
shipped file binds 53. Changing it there means the mapping's container half has to follow — `-p 5353:5353` for a file
that listens on 5353 — and the read-only state mount, the `NET_BIND_SERVICE` capability and the compose file's own
`53` half all assume the shipped value.

## Known limitations of this release

**Large answers arrive complete only over TCP.** A UDP answer that does not fit is cut before it goes on the wire: the
response is trimmed to the ceiling that applies — the smaller of the listener's `udp_size` and the buffer the client
advertised in its EDNS OPT record, with a client advertising nothing larger than 512 bytes, or sending no OPT record at
all, held to 512 — with `TC` set, its sections reduced to what fits and the question echoed back. The cache stores the
complete answer, so the client's retry over TCP receives every record.

Measured on the shipped image, `microsoft.com TXT` is 63 records and 5662 bytes over TCP; a UDP client that sends no
EDNS record got 7 of them:

```
$ dig @127.0.0.1 -p 53 +noedns +ignore TXT microsoft.com
;; flags: qr tc rd ra; QUERY: 1, ANSWER: 7, AUTHORITY: 0, ADDITIONAL: 0
;; MSG SIZE  rcvd: 473
$ dig @127.0.0.1 -p 53 +tcp TXT microsoft.com
;; flags: qr rd ra; QUERY: 1, ANSWER: 63, AUTHORITY: 0, ADDITIONAL: 1
;; MSG SIZE  rcvd: 5662
```

These counts are one capture of a public zone, and a public zone grows, so a capture taken today may not match. Check a
node against the ceiling arithmetic above — 512, the client's advertisement, the listener's `udp_size` — not against
these record counts.

An answer that fits is sent unchanged and unflagged: `dig @127.0.0.1 -p 53 +noedns +ignore A example.com` came back
with `flags: qr rd ra` and `MSG SIZE  rcvd: 83`, the same two records and the same size as the same query over TCP. A
larger advertised buffer buys a larger datagram, never one above the listener's ceiling: advertising 1232 returned 17 of
the 63 records in 1229 bytes, advertising 4096 returned 53 in 4002 bytes, and with `udp_size` lowered to 1232 the same
4096-advertising client got 1229 bytes back with `udp: 1232` in its OPT record — it is the listener's value, not the
client's, that sets the ceiling there. A client advertising 256 is held to 512: 484 bytes, `udp: 512` in the returned
OPT record. The untruncated answer is what the cache then holds — after a truncated UDP query, the TCP retry a moment
later logged `"from_cache":true` with no upstream exchange.

Seeing `TC` is not a fault, it is an instruction. A stub resolver, or `dig` without `+ignore`, retries over TCP by
itself — `dig @127.0.0.1 -p 53 +noedns TXT microsoft.com` prints `;; Truncated, retrying in TCP mode.` and then all 63
records, 5651 bytes. A client that ignores `TC`, or a stub that does not implement the retry, silently keeps the partial
set — 7 of 63 records above — and has no way to tell it from a complete answer. That is why TCP `:53` has to stay
reachable everywhere UDP is, and why a firewall rule that passes UDP and drops TCP turns large answers into quietly
short ones rather than into timeouts.

**The management process's `engine` block is not about this resolver.** In a split deployment `aegisd` has no engine
of its own, so `/api/v1/publish` and `/api/v1/status` report `"ready":false,"published":false,"generation":0` there at all times. Read the
resolver's `serving` line, `/readyz` and the snapshot directory instead. The `enforcement` list can also outlive reality: it was seen naming
a deleted policy as `loaded_by_engine` two generations after its removal.

**Publishing an empty rule set turns enforcement off without saying so.** Deleting the last policy and publishing
produced `{"generation":2,"rules":0}` with nothing above `DEBUG` logged on either process, and the previously blocked name began resolving.
Treat an empty policy list as a change needing a second pair of eyes and check the rule count in the publish response.

## Checking a running node

```
$ curl -s http://127.0.0.1:8080/readyz
{"status":"ready","checks":{"generation_loadable":"ok: generation 22","store_migrated":"ok: schema 8","token_issuable":"ok"}}
```

`/healthz` is plain liveness. `/readyz` is weaker than it looks: it names the newest generation it finds without proving
the resolver can load it — observed `"generation_loadable":"ok: generation 1"` on a directory whose only file the resolver
refused, answering SERVFAIL throughout. Cross-check the resolver's `serving` line and `reload refused` warnings.

At the documented default `log.level: info` there is no per-query line at all: the resolver's log holds start-up,
reload and fault messages, and nothing per answer. The one query-shaped thing that does appear at `info` is the
handoff failing, at most once every ten seconds, when nothing is listening on `dns.query_log_socket`:

```
{"level":"WARN","msg":"query log record not handed over","dropped":1,
 "err":"querylog: send to /run/aegis/querylog.sock: no such file or directory"}
```

Set `log.level: debug` and each answered query emits one line carrying `client`, `client_tag`, `name`, `qtype`,
`protocol`, `rcode`, `action`, `rule`, `upstream`, `generation`, `from_cache` and `detail` — enough to answer "why did
this name resolve, and under which generation" without a database:

```
{"level":"DEBUG","msg":"query","client_tag":"","client":"::ffff:172.17.0.1","name":"microsoft.com","qtype":16,
 "protocol":"udp","rcode":0,"action":"allow","rule":"","upstream":"1.1.1.1:53","generation":0,
 "from_cache":false,"detail":""}
```

`client_tag` is empty there for a source that matched no `clients[]` prefix. The durable record is a different shape:
`/api/v1/queries` entries carry `client_tag` only when a tag applied — the field is omitted otherwise, so do not
query the API for a marker that says "untagged" — and `client_id` is empty on every row this build writes. The
address itself is never stored, so `GET /api/v1/queries?client_id=host-gateway` returns `{"queries":[]}` while the
same rows unfiltered show `client_tag: gw`. Filter by tag, not by client id. `upstream` is empty on a cache hit and
`detail` is set only when the answer came from no live generation.
