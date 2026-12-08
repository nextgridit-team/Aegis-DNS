# Aegis DNS

Aegis DNS is a self-hosted filtering DNS resolver. It checks each question against a local policy snapshot. Matching block rules answer immediately. Permitted questions follow the configured upstream route. The resolver serves UDP and TCP.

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
