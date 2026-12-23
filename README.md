# Aegis DNS

Aegis DNS is a DNS threat detection, intelligence and response platform in development: a security
layer meant to turn the DNS traffic on your network into findings an operator or an agent can act
on, and to turn those findings into enforcement you can scope, verify and reverse. What runs today
is the layer underneath that aim — a self-hosted DNS firewall: a resolver that answers permitted
names from an upstream and refuses blocked ones, driven from policy snapshots you can change at
runtime through a REST API or an MCP server. It runs as a container, keeps working while its
management surface is down, and records every change in an audit chain you can verify.

Use cases and availability: [nextgridit.com/products/aegis-dns](https://www.nextgridit.com/products/aegis-dns/).

This page takes you from nothing to a resolver answering real queries, then through one scoped
policy change with its expected answer and its reversal. Everything below was verified against the tree
this page is published from; the published branch can lag this page by a commit, so where a quote and
your output disagree, this tree is the authority.

## What works today, and what is planned

The rest of the platform is planned in four areas. The table separates what a checkout of `main`
does today from what does not exist yet, so this page does not imply a capability that is not
built; each area links to where its planned work is tracked. It is not a SIEM, a case manager or a
general log store.

| Area | Available now | Planned |
| --- | --- | --- |
| [Behavioral detection](https://github.com/nextgridit-team/Aegis-DNS/milestone/1) | Queries are recorded and kept under retention windows, and a detector runtime runs bounded passes over them behind a durable cursor; seven detectors are registered — for a client asking for many generated-looking subdomains of one domain, for data carried in such subdomains, for many names that do not exist, for one name on a schedule, for many host names under one domain, for a domain new to the network at unusual hours, or for a client asking far above its usual rate — and what they raise is stored as findings that update while the behaviour goes on and close when it stops — and a labelled synthetic corpus with a per-detector scoring command (`test/detection`) measures them; findings have a store, REST and MCP triage surface (list, get, acknowledge, close) and a retention window of their own | Finding events and a findings view on the dashboard |
| [Active response](https://github.com/nextgridit-team/Aegis-DNS/milestone/3) | A `respond`-scoped credential contains a client with a temporary policy, verifies the block took effect, and reverses it; a candidate policy's impact can be previewed against recorded queries, and rules scope to a client or the source network they answer | Containment driven by a finding; comparing candidate policies against recorded traffic; verification that keeps running until a temporary policy expires |
| [Agent-native operation](https://github.com/nextgridit-team/Aegis-DNS/milestone/4) | REST API and [MCP server](docs/runbooks/mcp.md) over the same methods behind scoped credentials (`read`, `respond`, `admin`, `evidence`), a verifiable audit chain, an intake for external evidence from an EDR, firewall or WAF behind its own scope ([runbook](docs/runbooks/evidence.md)), a read-only dashboard with an event list, signed webhook delivery, and an incident drill (`make drill`) | Credentials limited to named clients and a maximum duration; an MCP prompt that walks an agent through a finding; a drill extended from detection to rollback |

Detection reads recorded queries in the management plane; nothing on the answer
path waits for it.

## Published images

GitHub Actions builds the resolver and management images from tested changes on `main`. Use matching `sha-<full-commit>` tags to deploy a pair. The `latest` tags follow passing main builds. With the deployment configuration and credentials prepared, set `AEGIS_IMAGE_PREFIX=ghcr.io/nextgridit-team/` and `AEGIS_TAG=sha-<full-commit>`, then run `docker compose pull` and `docker compose up -d --no-build`. The local demo below builds its own isolated fixture.

To move the resolver off 53 on the host, set `AEGIS_DNS_PORT` for `docker compose`, which uses it for the host half of the port mapping, and keep it out of the container's environment: there the resolver refuses it at start-up. [Publishing the resolver on another port](docs/runbooks/resolver-configuration.md#publishing-the-resolver-on-another-port) has both commands and their output.

## Quick start

You need Docker with Compose and `dig`. The example binds `127.0.0.1`, so it cannot answer queries
from your network and does not change your device's DNS settings.

```sh
git clone --branch main https://github.com/nextgridit-team/Aegis-DNS.git
cd Aegis-DNS
docker compose -f examples/local-demo/compose.yaml up --build -d
```

The example carries one rule (`blocked.test`) and a synthetic upstream that answers `192.0.2.7`
for anything else. Ask both paths:

```sh
dig @127.0.0.1 -p 15353 ok.test A +short                 # 192.0.2.7
dig @127.0.0.1 -p 15353 blocked.test A +noall +comments  # status: NXDOMAIN
```

Append `+tcp` to either command to check the TCP listener; both transports answer identically:

```sh
dig @127.0.0.1 -p 15353 +tcp ok.test A +short            # 192.0.2.7
dig @127.0.0.1 -p 15353 +tcp blocked.test A +noall +comments
```

Three things worth noticing: the permitted name is answered from the upstream, the blocked name is
refused without reaching it, and the refusal is `NXDOMAIN` — the client is told the name does not
exist, not handed a forged address. If port 15353 is taken, start Compose with `AEGIS_DEMO_PORT` and
use that port in the queries.

Tear down with `docker compose -f examples/local-demo/compose.yaml down`.

The example starts no management plane, so it serves no REST API and no MCP listener;
[the MCP runbook](docs/runbooks/mcp.md) turns that face on for a deployment.

## A scoped policy change, with its reversal

The demo stack is data-plane only; applying a policy is a management-API operation. The acceptance
test drives exactly that loop against an isolated resolver and a synthetic upstream on ephemeral
ports, using a scoped API token, so it is safe to run beside anything else on the machine.

```sh
go test -v -count=1 -run '^TestAuthorisedAgentDrivesResolutionOnBothTransports$' ./test/acceptance
```

What it does, in order, and what you should see:

1. A scoped agent creates a permanent enforce policy for `blocked.synthetic.test`. Because it is
   permanent, it arrives as `pending_approval` — the creating credential cannot activate it.
2. A second, distinct admin approves it. The approval itself compiles the new policy generation; the
explicit publish that follows then reports `unchanged: true`, because there is nothing left to
compile - `unchanged` is the publish finding the work already done, not a refusal to do it.
3. The agent queries the resolver. Expected, on **both** transports:

   ```
   udp: blocked.synthetic.test. -> NXDOMAIN, control.synthetic.test. -> NOERROR [192.0.2.7]
   tcp: blocked.synthetic.test. -> NXDOMAIN, control.synthetic.test. -> NOERROR [192.0.2.7]
   ```

   The control name is the part that matters: the block is scoped to one name, and the sibling name
   still resolves.
4. The agent reads the audit chain and verifies it: `entries: 5, intact: true`, with the create,
   the approval and the queries attributable to their actors and tokens.
5. **Reversal.** The same agent deletes the policy, and the name resolves again from the upstream.

Expected final line: `--- PASS: TestAuthorisedAgentDrivesResolutionOnBothTransports`, in about two
and a half seconds. The [test source](test/acceptance/authorised_agent_test.go) is short enough to
read as the specification of the loop.

`go test` needs the Go version declared in [go.mod](go.mod); the [build guide](docs/building.md)
covers the containerized suite if you would rather not install a toolchain.

## What these checks do and do not prove

Proven by the two commands above: the container builds and starts with no network and no external
services; both listeners answer; a block is scoped rather than global; a permanent policy needs a
second principal; the audit chain over the window verifies intact; a reversal restores resolution.

Not proven, and not implied: no latency or throughput claim (nothing here is benchmarked), no
independent security review, no load test beyond the synthetic fixtures, no multi-node or HA
behaviour, and no real-upstream behaviour beyond the stub the example ships. Treat this as a working
demonstration of the enforcement and audit design, not as a production sign-off.

An upgrade is a procedure rather than a promise, and it is shipped: the management plane applies the
schema step when it starts against an existing database on the same volume, refuses a store written
by a newer release instead of serving it, and the only rollback is the copy taken before the upgrade.
Take the copy first — `aegisctl store backup` — then follow
[Upgrading from an earlier release](docs/runbooks/retention.md#upgrading-from-an-earlier-release).
What a newer release adds to an existing store is in [RELEASE-NOTES.md](RELEASE-NOTES.md).

## Watch the walkthrough

[![Watch the 20-second DNS filtering walkthrough](docs/media/dns-demo-poster.png)](docs/media/dns-demo.mp4)

[Watch the narrated walkthrough (MP4)](docs/media/dns-demo.mp4) · [Read the transcript](docs/media/dns-demo.md) · [Download subtitles](docs/media/dns-demo.srt)

## How a question travels

```mermaid
flowchart LR
    Client["DNS client"] -->|"UDP or TCP"| Resolver["Aegis DNS"]
    Policy["Local policy snapshot"] --> Resolver
    Resolver -->|"Blocked name"| Block["NXDOMAIN to client"]
    Resolver -->|"Permitted name"| Upstream["Configured upstream"]
    Upstream -->|"Answer"| Client
```

The example upstream serves synthetic answers. For a real deployment, configure the resolver,
policy snapshots and upstreams for your network — review the [example
configuration](examples/local-demo/config.json) and the [license](LICENSE) first.
