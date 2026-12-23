# The MCP server — turning it on and connecting a client

Aegisd serves MCP as a second face over the same service methods as the REST API: the tools and
the routes answer from one implementation, so the two faces cannot disagree about an operation.
Both transports are off by default; this runbook turns them on and connects a client. Minting the
credential itself — the loopback bootstrap, rotation, recovery — is the subject of
[Credentials](credential-lifecycle.md).

## Turning it on

`aegisd` takes three flags for the MCP surface:

| flag | default | what it does |
| --- | --- | --- |
| `-mcp-addr` | empty (off) | serve MCP over Streamable HTTP on its own listener at this address |
| `-mcp-stdio` | `false` | also serve MCP over stdin/stdout; logs go to stderr so stdout stays protocol |
| `-mcp-token` | empty (also read from `AEGIS_MCP_TOKEN`) | the credential a stdio session acts as |

The HTTP listener is separate from the management API's own `-addr`: one process, two listeners,
each on the address you choose. A shape that keeps both on this machine:

    aegisd -addr 127.0.0.1:8080 -mcp-addr 127.0.0.1:8090 \
        -db /var/lib/aegis-dns/aegis.db -snapshot-dir /var/lib/aegis-dns/snapshots -token-pepper …

On start-up the log names the listener and the tool count:

    aegisd MCP over streamable HTTP addr=127.0.0.1:8090 tools=44

## Connecting over the network

The HTTP face speaks Streamable HTTP. Point any MCP client that supports it at the listener's
URL — `http://127.0.0.1:8090/` for the shape above — and give the client a way to send
`Authorization: Bearer <secret>` on every request. A request with no credential, or one the
platform does not recognise, is refused before the protocol runs:

```
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8090/
401
$ curl -s http://127.0.0.1:8090/
{"error":{"code":"unauthenticated","detail":"the MCP endpoint requires an Authorization: Bearer credential","status":401}}
```

The refusal carries `WWW-Authenticate: Bearer realm="aegis-mcp"` and a problem object whose
detail reads `the MCP endpoint requires an Authorization: Bearer credential`. A client that cannot send
headers cannot use this face; a revoked credential is distinguishable from a missing one in the
body's `code`. Mint the credential first, as [Credentials](credential-lifecycle.md) describes.

### The scopes a session needs

A session can call only the tools its credential's scopes allow, and the scopes are the same
ones the REST API uses: `admin` implies `respond` implies `read`, and `admin` widens into
`evidence`, which implies nothing on its own.

- `read` lists and reads: `queries.list`, `findings.list`, `findings.get`, `findings.list_expected`, `audit.verify`,
  `events.list`, `policies.preview` and their neighbours;
- `respond` adds the temporary-policy path — a policy with a `ttl` and an `incident_id` that
  expires on its own — and the triage decision: `findings.set_status` acknowledges or closes
  a finding, and `findings.remove_expected` ends a mark on an expected one;
- `admin` adds management: feeds, publishing, approvals, credentials, webhook subscriptions, and
  `findings.mark_expected`.
- `evidence` carries exactly one tool — `evidence.submit`, the batch intake from an EDR,
  firewall or WAF — and implies nothing, not even read; only admin widens into it.

A call outside the session's scopes is refused with the scope it needs, on both faces alike.

## Connecting over stdio

Start `aegisd -mcp-stdio` and point the client at the process: the client's JSON-RPC goes to the
daemon's stdin and its responses come back on stdout, while the daemon's own logs stay on stderr.
The session acts as one credential, named by `-mcp-token` or `AEGIS_MCP_TOKEN` in the daemon's
environment — there is no per-call credential on this face, so the credential you hand the
process is the authority the session has.

The incident drill is the worked example: `make drill` starts a sidecar with `-mcp-stdio` and
drives the whole responder workflow through it —
[the drill runbook](agent-incident-response.md).

## Proving it works

The acceptance test drives a real protocol client — the same SDK the server is built on — over
Streamable HTTP with a bearer credential, mints scoped credentials, applies a temporary rule
through MCP, and checks REST observes the same state:

```
$ go test -count=1 -run '^TestMCPResponderAppliesScopedExpiringRuleAndCannotRevert$' ./test/acceptance
```

The audit chain names the face an entry came from — `mcp-http` when the request carried headers,
`mcp-stdio` when the session was the process credential — so an operator can tell which face an
agent used.
