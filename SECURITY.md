# Security policy

Aegis DNS is a security product, so please report suspected vulnerabilities privately rather than
in a public issue.

## Reporting a vulnerability

Use GitHub's private advisory form:

https://github.com/nextgridit-team/Aegis-DNS/security/advisories/new

Include, where you can:

- the image tag or digest (`ghcr.io/nextgridit-team/aegis-dns-resolver` or
  `aegis-dns-management`, a `sha-<full-commit>` tag, or a digest), and whether the deployment is
  the stock `docker-compose.yml`;
- the affected component — resolver, management API, MCP server, dashboard, feed tooling — and
  the relevant configuration (scopes in use, retention windows, upstreams, clients);
- reproduction steps or a proof of concept, using synthetic data;
- the observed impact and any preconditions.

Do not include production credentials, private keys, recorded query logs or personal data. Redact
anything you must show.

## What to expect

Aegis DNS is maintained on a best-effort basis. There is no bug bounty and no guaranteed response
time; we aim to acknowledge a complete report within five business days, confirm or dispute the
finding, and agree on disclosure timing before any public write-up. Please allow a reasonable
window to ship a fix before publishing details.

## Scope

In scope: the published images, the supplied Compose deployment, the management API, the MCP
server, the read-only dashboard, and the feed and policy tooling in this repository.

Out of scope: findings that require a compromised host or Docker daemon; vulnerabilities in
upstream dependencies without an Aegis DNS-specific impact (report those upstream); and
configuration the documentation already warns about, such as binding the dashboard beyond
loopback without an authenticating proxy in front of it, or pointing a network at the shipped
default upstream without reviewing it.

## Supported versions

There is no version number or release series yet. Every tested change on `main` publishes new
`sha-<full-commit>` images and moves `latest`; older images are not patched. Pin a deployment by
digest, and reproduce against the newest published image or `main` when you can.
