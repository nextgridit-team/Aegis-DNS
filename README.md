# Aegis DNS

**Product page:** <https://www.nextgridit.com/products/aegis-dns/> — what this is, who it is for, and how it is
positioned. This repository is the implementation: source, a tested quick start, and the checks below.

Aegis DNS is a self-hosted **DNS firewall**. It checks each DNS question against a local policy snapshot. A matching block rule can return `NXDOMAIN` immediately. Permitted questions follow the configured upstream route over UDP or TCP.

The project is building a management API and a Model Context Protocol (MCP) interface so an authorized AI agent can update DNS policy as an incident unfolds. For example, when a defender identifies a suspicious domain, an agent could request a scoped block, check the resolver's answer, and reverse the change if the indicator was wrong. DNS is one layer of that response alongside application and endpoint controls.

**What you can verify today.** The quick start demonstrates DNS enforcement using a supplied policy snapshot; the walkthrough below shows an allowed name and a blocked name over both transports. The REST management API is implemented and is what the repository's acceptance test drives end to end. The **MCP interface is still under development**, so agent operation over MCP is a design commitment rather than something you can exercise from this branch today.

[![Watch the 20-second DNS filtering walkthrough](docs/media/dns-demo-poster.png)](docs/media/dns-demo.mp4)

[Watch the walkthrough (MP4)](docs/media/dns-demo.mp4) · [Read the transcript](docs/media/dns-demo.md)

## Try the resolver

You need Docker with Compose and `dig`. The example contains one rule for `blocked.test` and a synthetic upstream that answers `192.0.2.7`. It binds to the loopback interface. You can try both paths without changing your device's DNS settings.

```sh
git clone --branch fleet/integration https://github.com/nextgridit-team/Aegis-DNS.git
cd Aegis-DNS
chmod a+rx examples/local-demo/snapshots
chmod a+r examples/local-demo/config.json examples/local-demo/snapshots/*.json
docker compose -f examples/local-demo/compose.yaml up --build -d
dig @127.0.0.1 -p 15353 ok.test A +short
dig @127.0.0.1 -p 15353 blocked.test A +noall +comments
```

The first query returns `192.0.2.7`. The second returns `status: NXDOMAIN`. Append `+tcp` to either command to check TCP. If another service uses port 15353, set `AEGIS_DEMO_PORT` before starting Compose and use that port in the queries.

```sh
docker compose -f examples/local-demo/compose.yaml down
```

## What the published revision is checked against

Every revision published to this branch carries two status checks, run against that revision deployed on our own
infrastructure rather than against a local build:

- **Nexus / DNS deployment** — the resolver is deployed from this revision and answers both ways: an allowed name
  returns the expected address and a blocked name returns `NXDOMAIN`, over **UDP and TCP**. This is a semantic
  check on enforcement, not a performance or throughput claim.
- **Nexus / Management API** — the management surface is reachable: the capabilities endpoint answers, and policy
  access requires authentication.

What those checks do **not** cover: a full agent-driven policy change in the deployed environment. The end-to-end
agent loop — an authorised caller applies a scoped change, observes the resolver's answer on both transports, sees
the audit record naming the actor and policy, and reverses it, plus refused out-of-scope writes — is exercised by
the repository's acceptance test (`test/acceptance`) against local binaries. Extending the deployed checks to the
management surfaces is planned, not done.

## How a question travels

```mermaid
flowchart LR
    Client["DNS client"] -->|"UDP or TCP"| Resolver["Aegis DNS"]
    Policy["Local policy snapshot"] --> Resolver
    Resolver -->|"Blocked name"| Block["NXDOMAIN to client"]
    Resolver -->|"Permitted name"| Upstream["Configured upstream"]
    Upstream -->|"Answer"| Client
```

The example upstream serves synthetic answers. For a real deployment, configure the resolver, policy snapshots, and upstreams for your network. The walkthrough shows a development build. Review the [example configuration](examples/local-demo/config.json) and [license](LICENSE) before deploying.
