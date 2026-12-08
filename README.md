# Aegis DNS

Aegis DNS is a self-hosted DNS firewall. This guide runs a development build on loopback, sends one allowed query and one blocked query, and shows how to verify the answers. See the [product page](https://www.nextgridit.com/products/aegis-dns/) for use cases and availability.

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

## Verify a policy change

Install the Go version declared in [go.mod](go.mod) and run the REST acceptance test from the repository root. The [build guide](docs/building.md) also covers the full containerized test suite.

```sh
go test -v -count=1 -run '^TestAuthorisedAgentDrivesResolutionOnBothTransports$' ./test/acceptance
```

The test starts an isolated resolver and upstream. A scoped client applies a block over REST, checks the blocked and control answers over UDP and TCP, verifies the audit record, then reverses the change and checks that the name resolves again. The expected result is `PASS`. [Test implementation](test/acceptance/authorised_agent_test.go)

The [integration PR](https://github.com/nextgridit-team/Aegis-DNS/pull/1) reports three checks for tested revisions. **Nexus / DNS deployment** verifies the allowed and blocked answers on both transports. **Nexus / Management API** verifies capability discovery and authentication. **Nexus / REST policy lifecycle** runs the synthetic apply, verify and reverse test on Nexus against the GitHub revision.

## Watch the DNS queries

[![Watch the 20-second DNS filtering walkthrough](docs/media/dns-demo-poster.png)](docs/media/dns-demo.mp4)

[Watch the walkthrough (MP4)](docs/media/dns-demo.mp4) · [Read the transcript](docs/media/dns-demo.md)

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
