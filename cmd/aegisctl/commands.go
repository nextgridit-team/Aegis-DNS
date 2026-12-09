package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// strList collects a repeatable string flag.
type strList []string

func (s *strList) String() string { return strings.Join(*s, ",") }
func (s *strList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func newFS(name string, errOut interface{ Write([]byte) (int, error) }) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errOut)
	return fs
}

// splitID peels a leading positional id off the argument list so `policy revert pol_x
// --version 1` and `policy revert --version 1 pol_x` are not both required to work.
func splitID(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func qpath(base string, kv ...string) string {
	var parts []string
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			parts = append(parts, kv[i]+"="+kv[i+1])
		}
	}
	if len(parts) == 0 {
		return base
	}
	return base + "?" + strings.Join(parts, "&")
}

func (c *client) get(ctx context.Context, path string) int {
	status, raw, err := c.do(ctx, "GET", path, nil)
	if err != nil {
		return c.fail(err)
	}
	c.emit(status, raw)
	return exitOK
}

// ---------------------------------------------------------------- token

func cmdToken(ctx context.Context, c *client, args []string, g *globals) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.errOut, "aegisctl: token requires create|list|revoke")
		return exitUsage
	}
	switch args[0] {
	case "create":
		fs := newFS("token create", c.errOut)
		agentID := fs.String("agent-id", "", "agent identifier (required)")
		var scopes strList
		fs.Var(&scopes, "scope", "scope: read|respond|admin (repeatable; default read)")
		ttl := fs.Duration("ttl", 0, "lifetime, e.g. 720h (0 = no expiry)")
		desc := fs.String("description", "", "free-text description")
		save := fs.Bool("save-credentials", false, "write the minted token to the credentials file")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		body := map[string]any{"agent_id": *agentID, "description": *desc}
		if len(scopes) > 0 {
			body["scopes"] = []string(scopes)
		}
		if *ttl > 0 {
			body["ttl"] = ttl.String()
		}
		status, raw, err := c.do(ctx, "POST", "/api/v1/auth/tokens", body)
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		if *save {
			var issued struct {
				Secret string `json:"secret"`
			}
			if err := jsonUnmarshal(raw, &issued); err != nil {
				_, _ = fmt.Fprintf(c.errOut, "aegisctl: warning: could not parse issued token: %v\n", err)
				return exitOK
			}
			if err := saveCredentials(g.credentials, g.server, issued.Secret); err != nil {
				_, _ = fmt.Fprintf(c.errOut, "aegisctl: warning: token minted but not saved: %v\n", err)
				return exitOK
			}
			c.progress("credentials written to %s", g.credentials)
		}
		return exitOK
	case "list":
		fs := newFS("token list", c.errOut)
		agent := fs.String("agent-id", "", "filter by agent")
		cursor := fs.String("cursor", "", "pagination cursor")
		limit := fs.Int("limit", 0, "page size")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		return c.get(ctx, qpath("/api/v1/auth/tokens", "agent_id", *agent, "cursor", *cursor, "limit", itoaPtr(*limit)))
	case "revoke":
		id, rest := splitID(args[1:])
		fs := newFS("token revoke", c.errOut)
		idFlag := fs.String("id", "", "token id")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		if *idFlag != "" {
			id = *idFlag
		}
		if id == "" {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: token revoke requires a token id")
			return exitUsage
		}
		status, raw, err := c.do(ctx, "DELETE", "/api/v1/auth/tokens/"+id, nil)
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	}
	_, _ = fmt.Fprintf(c.errOut, "aegisctl: unknown token verb %q\n", args[0])
	return exitUsage
}

// ---------------------------------------------------------------- feed

func cmdFeed(ctx context.Context, c *client, args []string, g *globals) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.errOut, "aegisctl: feed requires list|get|create|delete|sync")
		return exitUsage
	}
	switch args[0] {
	case "list":
		fs := newFS("feed list", c.errOut)
		enabled := fs.String("enabled", "", "true|false")
		category := fs.String("category", "", "filter by category")
		cursor := fs.String("cursor", "", "pagination cursor")
		limit := fs.Int("limit", 0, "page size")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		return c.get(ctx, qpath("/api/v1/feeds", "enabled", *enabled, "category", *category,
			"cursor", *cursor, "limit", itoaPtr(*limit)))
	case "get":
		id, rest := splitID(args[1:])
		if id == "" && len(rest) > 0 {
			id = rest[0]
		}
		if id == "" {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: feed get requires an id")
			return exitUsage
		}
		return c.get(ctx, "/api/v1/feeds/"+id)
	case "create":
		fs := newFS("feed create", c.errOut)
		name := fs.String("name", "", "feed name (required)")
		url := fs.String("url", "", "source URL or file path (required)")
		dialect := fs.String("dialect", "hosts", "hosts|adblock|rpz")
		category := fs.String("category", "", "category")
		refresh := fs.Duration("refresh-every", 24*time.Hour, "refresh interval")
		license := fs.String("license", "", "licence identifier")
		terms := fs.String("terms-url", "", "terms URL")
		ackBy := fs.String("ack-by", "", "person or agent accepting the terms")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		body := map[string]any{
			"name": *name, "url": *url, "dialect": *dialect, "category": *category,
			"refresh_every": refresh.String(), "license": *license, "terms_url": *terms, "ack_by": *ackBy,
		}
		status, raw, err := c.do(ctx, "POST", "/api/v1/feeds", body)
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	case "delete":
		id, rest := splitID(args[1:])
		if id == "" && len(rest) > 0 {
			id = rest[0]
		}
		if id == "" {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: feed delete requires an id")
			return exitUsage
		}
		status, raw, err := c.do(ctx, "DELETE", "/api/v1/feeds/"+id, nil)
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	case "sync":
		id, rest := splitID(args[1:])
		fs := newFS("feed sync", c.errOut)
		all := fs.Bool("all", false, "sync every enabled feed")
		idFlag := fs.String("id", "", "feed id")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		if *idFlag != "" {
			id = *idFlag
		}
		if *all || id == "" {
			c.progress("syncing all enabled feeds")
			status, raw, err := c.do(ctx, "POST", "/api/v1/feeds/sync", nil)
			if err != nil {
				return c.fail(err)
			}
			c.emit(status, raw)
			return exitOK
		}
		c.progress("syncing feed %s", id)
		status, raw, err := c.do(ctx, "POST", "/api/v1/feeds/"+id+"/sync", nil)
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	}
	_, _ = fmt.Fprintf(c.errOut, "aegisctl: unknown feed verb %q\n", args[0])
	return exitUsage
}

// ---------------------------------------------------------------- publish

func cmdPublish(ctx context.Context, c *client, args []string, g *globals) int {
	fs := newFS("publish", c.errOut)
	statusOnly := fs.Bool("status", false, "report the current generation")
	revert := fs.Uint64("revert", 0, "restore the compiled set to this generation")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *statusOnly {
		return c.get(ctx, "/api/v1/publish")
	}
	if *revert > 0 {
		c.progress("reverting ruleset to generation %d", *revert)
		status, raw, err := c.do(ctx, "POST", "/api/v1/publish/revert", map[string]any{"generation": *revert, "confirm": true})
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	}
	c.progress("compiling and publishing")
	status, raw, err := c.do(ctx, "POST", "/api/v1/publish", nil)
	if err != nil {
		return c.fail(err)
	}
	c.emit(status, raw)
	return exitOK
}

// ---------------------------------------------------------------- policy

func cmdPolicy(ctx context.Context, c *client, args []string, g *globals) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.errOut, "aegisctl: policy requires list|get|create|update|delete|preview|revert")
		return exitUsage
	}
	verb := args[0]
	switch verb {
	case "list":
		fs := newFS("policy list", c.errOut)
		state := fs.String("state", "", "active|revoked|pending_approval")
		enforcement := fs.String("enforcement", "", "accepted|loaded_by_engine|verified_blocking|failed")
		cursor := fs.String("cursor", "", "pagination cursor")
		limit := fs.Int("limit", 0, "page size")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		return c.get(ctx, qpath("/api/v1/policies", "state", *state, "enforcement", *enforcement,
			"cursor", *cursor, "limit", itoaPtr(*limit)))
	case "get":
		id, rest := splitID(args[1:])
		if id == "" && len(rest) > 0 {
			id = rest[0]
		}
		if id == "" {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: policy get requires an id")
			return exitUsage
		}
		return c.get(ctx, "/api/v1/policies/"+id)
	case "delete":
		id, rest := splitID(args[1:])
		if id == "" && len(rest) > 0 {
			id = rest[0]
		}
		if id == "" {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: policy delete requires an id")
			return exitUsage
		}
		status, raw, err := c.do(ctx, "DELETE", "/api/v1/policies/"+id, nil)
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	case "create", "update", "preview":
		id, rest := splitID(args[1:])
		fs := newFS("policy "+verb, c.errOut)
		file := fs.String("file", "", "JSON PolicySpec file")
		name := fs.String("name", "", "policy name")
		mode := fs.String("mode", "enforce", "monitor|enforce")
		priority := fs.Int("priority", 100, "priority")
		pattern := fs.String("pattern", "", "rule pattern")
		match := fs.String("match", "subdomains", "exact|subdomains|wildcard")
		action := fs.String("action", "nxdomain", "allow|nxdomain|nodata")
		desc := fs.String("description", "", "description")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		var body any
		if *file != "" {
			raw, err := os.ReadFile(*file)
			if err != nil {
				_, _ = fmt.Fprintf(c.errOut, "aegisctl: %v\n", err)
				return exitUsage
			}
			body = jsonRaw(raw)
			if *name != "" || *pattern != "" {
				_, _ = fmt.Fprintln(c.errOut, "aegisctl: --file cannot be combined with inline rule flags")
				return exitUsage
			}
		} else {
			if *name == "" || *pattern == "" {
				_, _ = fmt.Fprintln(c.errOut, "aegisctl: a policy needs --name and --pattern, or --file")
				return exitUsage
			}
			body = map[string]any{
				"name": *name, "description": *desc, "mode": *mode, "priority": *priority,
				"rules": []map[string]any{{"pattern": *pattern, "match": *match, "action": *action}},
			}
		}
		var path string
		var method string
		switch verb {
		case "create":
			path, method = "/api/v1/policies", "POST"
		case "update":
			if id == "" && len(rest) > 0 {
				id = rest[0]
			}
			if id == "" {
				_, _ = fmt.Fprintln(c.errOut, "aegisctl: policy update requires an id")
				return exitUsage
			}
			path, method = "/api/v1/policies/"+id, "PUT"
		case "preview":
			path, method = "/api/v1/policies/preview", "POST"
		}
		status, raw, err := c.do(ctx, method, path, body)
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	case "revert":
		id, rest := splitID(args[1:])
		fs := newFS("policy revert", c.errOut)
		idFlag := fs.String("id", "", "policy id")
		version := fs.Uint("version", 0, "version to restore")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		if *idFlag != "" {
			id = *idFlag
		}
		if id == "" || *version == 0 {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: policy revert requires an id and --version")
			return exitUsage
		}
		status, raw, err := c.do(ctx, "POST", "/api/v1/policies/"+id+"/revert",
			map[string]any{"version": *version})
		if err != nil {
			return c.fail(err)
		}
		c.emit(status, raw)
		return exitOK
	}
	_, _ = fmt.Fprintf(c.errOut, "aegisctl: unknown policy verb %q\n", verb)
	return exitUsage
}

// ---------------------------------------------------------------- query, audit

func cmdQuery(ctx context.Context, c *client, args []string, g *globals) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.errOut, "aegisctl: query requires list|get")
		return exitUsage
	}
	switch args[0] {
	case "list":
		fs := newFS("query list", c.errOut)
		clientID := fs.String("client-id", "", "filter by client")
		name := fs.String("name", "", "filter by queried name")
		action := fs.String("action", "", "filter by action")
		since := fs.String("since", "", "RFC 3339 lower bound")
		cursor := fs.String("cursor", "", "pagination cursor")
		limit := fs.Int("limit", 0, "page size")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		return c.get(ctx, qpath("/api/v1/queries", "client_id", *clientID, "name", *name,
			"action", *action, "since", *since, "cursor", *cursor, "limit", itoaPtr(*limit)))
	case "get":
		id, rest := splitID(args[1:])
		if id == "" && len(rest) > 0 {
			id = rest[0]
		}
		if id == "" {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: query get requires an id")
			return exitUsage
		}
		return c.get(ctx, "/api/v1/queries/"+id)
	}
	_, _ = fmt.Fprintf(c.errOut, "aegisctl: unknown query verb %q\n", args[0])
	return exitUsage
}

func cmdAudit(ctx context.Context, c *client, args []string, g *globals) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(c.errOut, "aegisctl: audit requires list|get|verify")
		return exitUsage
	}
	switch args[0] {
	case "list":
		fs := newFS("audit list", c.errOut)
		actor := fs.String("actor-id", "", "filter by actor")
		action := fs.String("action", "", "filter by action")
		outcome := fs.String("outcome", "", "allowed|denied|failed")
		cursor := fs.String("cursor", "", "pagination cursor")
		limit := fs.Int("limit", 0, "page size")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		return c.get(ctx, qpath("/api/v1/audit", "actor_id", *actor, "action", *action,
			"outcome", *outcome, "cursor", *cursor, "limit", itoaPtr(*limit)))
	case "get":
		id, rest := splitID(args[1:])
		if id == "" && len(rest) > 0 {
			id = rest[0]
		}
		if id == "" {
			_, _ = fmt.Fprintln(c.errOut, "aegisctl: audit get requires an id")
			return exitUsage
		}
		return c.get(ctx, "/api/v1/audit/"+id)
	case "verify":
		fs := newFS("audit verify", c.errOut)
		from := fs.String("from", "", "first entry id")
		to := fs.String("to", "", "last entry id")
		if err := fs.Parse(args[1:]); err != nil {
			return exitUsage
		}
		return c.get(ctx, qpath("/api/v1/audit/verify", "from", *from, "to", *to))
	}
	_, _ = fmt.Fprintf(c.errOut, "aegisctl: unknown audit verb %q\n", args[0])
	return exitUsage
}

// helpers

func itoaPtr(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}
