package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// globals are the flags every subcommand shares. They precede the resource word.
type globals struct {
	server      string
	token       string
	credentials string
	timeout     time.Duration
}

func run(args []string, out, errOut *os.File) int {
	// Output is always one JSON object per result, so --json is accepted anywhere as an
	// explicit assertion of that contract rather than a mode switch. At least one test above
	// the CLI level passes it after the verb, so it is stripped before per-verb parsing.
	kept := args[:0]
	for _, a := range args {
		if a != "--json" && a != "-json" {
			kept = append(kept, a)
		}
	}
	args = kept

	fs := flag.NewFlagSet("aegisctl", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var g globals
	fs.StringVar(&g.server, "server", envOr("AEGIS_URL", "http://127.0.0.1:8080"), "base URL of aegisd")
	fs.StringVar(&g.token, "token", os.Getenv("AEGIS_TOKEN"), "bearer token (else AEGIS_TOKEN, else credentials file)")
	fs.StringVar(&g.credentials, "credentials", envOr("AEGIS_CREDENTIALS", "~/.config/aegis/credentials.json"), "credentials file")
	fs.DurationVar(&g.timeout, "timeout", 60*time.Second, "HTTP timeout")
	fs.Usage = func() { usage(errOut) }
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitUsage
	}
	rest := fs.Args()
	if len(rest) == 0 {
		usage(errOut)
		return exitUsage
	}

	// The store verbs act on the state file, not on a server. They are dispatched before a
	// credential is looked for, because the situation they exist for is one where no
	// credential exists and the daemon is stopped — reading a credentials file first would
	// make the offline path depend on the online one.
	if rest[0] == "store" {
		storeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return cmdStore(storeCtx, rest[1:], out, errOut)
	}

	// The credentials file is consulted only when no token was supplied, so a caller with
	// an explicit token never depends on a file being readable.
	if g.token == "" {
		fileURL, fileToken, err := loadCredentials(g.credentials)
		if err != nil {
			_, _ = fmt.Fprintf(errOut, "aegisctl: %v\n", err)
			return exitUsage
		}
		if g.server == envOr("AEGIS_URL", "http://127.0.0.1:8080") && fileURL != "" {
			g.server = fileURL
		}
		g.token = fileToken
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c := newClient(g.server, g.token, out, errOut)
	c.http.Timeout = g.timeout

	return dispatch(ctx, c, rest[0], rest[1:], &g)
}

func dispatch(ctx context.Context, c *client, resource string, args []string, g *globals) int {
	switch resource {
	case "token":
		return cmdToken(ctx, c, args, g)
	case "feed":
		return cmdFeed(ctx, c, args, g)
	case "publish":
		return cmdPublish(ctx, c, args, g)
	case "policy":
		return cmdPolicy(ctx, c, args, g)
	case "query":
		return cmdQuery(ctx, c, args, g)
	case "audit":
		return cmdAudit(ctx, c, args, g)
	case "drill":
		return cmdDrill(ctx, c, args, g)
	case "status":
		return cmdStatus(ctx, c)
	case "health":
		return cmdHealth(ctx, c)
	case "ready":
		return cmdReady(ctx, c)
	case "help", "-h", "--help":
		usage(c.errOut)
		return exitOK
	default:
		_, _ = fmt.Fprintf(c.errOut, "aegisctl: unknown resource %q\n\n", resource)
		usage(c.errOut)
		return exitUsage
	}
}

func cmdHealth(ctx context.Context, c *client) int {
	status, raw, err := c.do(ctx, "GET", "/healthz", nil)
	if err != nil {
		return c.fail(err)
	}
	c.emit(status, raw)
	return exitOK
}

func cmdReady(ctx context.Context, c *client) int {
	status, raw, err := c.do(ctx, "GET", "/readyz", nil)
	if err != nil {
		return c.fail(err)
	}
	c.emit(status, raw)
	return exitOK
}

func cmdStatus(ctx context.Context, c *client) int {
	status, raw, err := c.do(ctx, "GET", "/api/v1/status", nil)
	if err != nil {
		return c.fail(err)
	}
	c.emit(status, raw)
	return exitOK
}

func usage(w interface{ Write([]byte) (int, error) }) {
	const text = `aegisctl — non-interactive client for aegisd

Usage:
  aegisctl [global flags] <resource> <verb> [flags]

Resources:
  token create|list|revoke        credentials and scopes
  feed list|get|create|delete|sync   sources and synchronization
  publish [--status|--revert N]   compile and publish a generation
  policy list|get|create|update|delete|preview|revert
  query list|get                  recorded query history
  audit list|get|verify           the append-only actor log
  drill                           run the incident-response drill against a scratch instance
  status                          engine + generation in one read
  health | ready                  liveness and readiness
  store check|backup|restore|purge-credentials
                                  offline: integrity, one consistent copy, putting it back,
                                  and emptying the credential table, straight against the
                                  state file with the daemon stopped (no --token, no server)

Global flags:
  --server URL         default http://127.0.0.1:8080 (env AEGIS_URL)
  --token TOKEN        bearer token (env AEGIS_TOKEN, else --credentials file)
  --credentials PATH   default ~/.config/aegis/credentials.json
  --timeout DURATION   HTTP timeout (default 60s)

Output: one JSON object per result on stdout; progress on stderr.
Exit: 0 ok, 4 refused, 5 failed, 6 not-yet-ready, 7 busy (retry).
`
	_, _ = w.Write([]byte(text))
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
