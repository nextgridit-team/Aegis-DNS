// Command aegisctl is the operator CLI and the reference client for the REST API. It is
// non-interactive by construction: every operation is flags plus a JSON body, every result
// is one JSON object on stdout, and progress goes to stderr so an agent can parse stdout
// without scraping (D68(b)).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Exit codes. A driving agent branches on these, never on the message.
const (
	exitOK      = 0
	exitUsage   = 2
	exitRefused = 4 // 4xx: the request was understood and refused
	exitFailed  = 5 // 5xx or transport failure: the platform failed
	exitBusy    = 7 // retryable contention (ErrPublishBusy)
	exitNotYet  = 6 // readiness said "not yet", which is not the same as broken (D68(d))
)

// problem mirrors the server's RFC 9457 body. Only fields an agent acts on are read.
type problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail"`
	Code      string `json:"code"`
	Field     string `json:"field"`
	Need      string `json:"need"`
	RequestID string `json:"request_id"`
}

// client is one configured connection to aegisd.
type client struct {
	url    string
	token  string
	http   *http.Client
	out    io.Writer
	errOut io.Writer
}

func newClient(url, token string, out, errOut io.Writer) *client {
	return &client{
		url: strings.TrimRight(url, "/"), token: token,
		http:   &http.Client{Timeout: 60 * time.Second},
		out:    out,
		errOut: errOut,
	}
}

// do performs one call and returns the raw body. A non-2xx response is returned as an
// *apiError carrying the parsed problem, never as a generic Go error: the exit code and the
// printed object both come from it.
func (c *client) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("encode body: %w", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode >= 400 {
		var p problem
		if err := json.Unmarshal(raw, &p); err != nil {
			p = problem{Status: resp.StatusCode, Detail: string(raw), Code: "http_" + http.StatusText(resp.StatusCode)}
		}
		return resp.StatusCode, raw, &apiError{problem: p, raw: raw}
	}
	return resp.StatusCode, raw, nil
}

// apiError is a refused or failed call.
type apiError struct {
	problem problem
	raw     []byte
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%s: %s", e.problem.Code, e.problem.Detail)
}

// exitCode maps the response to the CLI's stable status.
func (e *apiError) exitCode() int {
	switch e.problem.Code {
	case "busy":
		return exitBusy
	case "unavailable":
		return exitNotYet
	}
	if e.problem.Status >= 400 && e.problem.Status < 500 {
		return exitRefused
	}
	return exitFailed
}

// emit prints one JSON value on stdout. Empty bodies become {"ok":true,"status":N} so every
// command's stdout is exactly one parseable object.
func (c *client) emit(status int, raw []byte) {
	if len(bytes.TrimSpace(raw)) == 0 {
		_ = json.NewEncoder(c.out).Encode(map[string]any{"ok": true, "status": status})
		return
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		_, _ = c.out.Write(raw)
		if !bytes.HasSuffix(raw, []byte("\n")) {
			_, _ = fmt.Fprintln(c.out)
		}
		return
	}
	_, _ = fmt.Fprintln(c.out, buf.String())
}

// fail prints the problem object on stdout (machine-readable, same as a success payload) and
// a one-line human hint on stderr. It returns the exit code.
func (c *client) fail(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		c.emit(ae.problem.Status, ae.raw)
		_, _ = fmt.Fprintf(c.errOut, "aegisctl: %s: %s\n", ae.problem.Code, ae.problem.Detail)
		return ae.exitCode()
	}
	obj := map[string]any{
		"ok": false, "code": "transport_error", "detail": err.Error(),
	}
	_ = json.NewEncoder(c.out).Encode(obj)
	_, _ = fmt.Fprintf(c.errOut, "aegisctl: %v\n", err)
	return exitFailed
}

// progress writes a human line to stderr, never to stdout.
func (c *client) progress(format string, args ...any) {
	_, _ = fmt.Fprintf(c.errOut, "aegisctl: "+format+"\n", args...)
}

// loadCredentials reads the credentials file, if it exists.
func loadCredentials(path string) (url, token string, err error) {
	path = expandHome(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "", nil
		}
		return "", "", err
	}
	var f struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", "", fmt.Errorf("credentials file %s: %w", path, err)
	}
	return f.URL, f.Token, nil
}

// saveCredentials writes the file with 0600. It is a deliberate explicit action
// (--save-credentials), not a wizard: nothing is written unless asked.
func saveCredentials(path, url, token string) error {
	path = expandHome(path)
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(map[string]string{"url": url, "token": token}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + p[1:]
		}
	}
	return p
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return "."
}
