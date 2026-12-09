// Package ingest fetches a source and turns it into stored entries.
//
// It is the layer that may touch the network and the database; the adapter it calls knows
// neither, and the data plane never sees this package (a boundary test enforces that the
// shipped binary does not link storage, and therefore not this).
package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DefaultMaxBytes is the size cap on a source body. It is enforced while reading rather than
// from Content-Length: a cap checked against a header is a suggestion, and the header can be
// absent or wrong.
const DefaultMaxBytes = 64 << 20

// ErrTooLarge is returned when a source exceeds the size cap.
var ErrTooLarge = errors.New("ingest: source exceeds the size cap")

// ErrEmptyBody is a successful response carrying no bytes. It is a failed sync, not an empty
// feed: an empty list is a source that publishes nothing, and zero bytes is a source that
// told us nothing at all (criterion 4).
var ErrEmptyBody = errors.New("ingest: response body is empty")

// ErrTruncated is a response body shorter than the response declared, or a transfer that
// stopped before its framing said the body was complete. The bytes that arrived may parse,
// but they are a fragment, and a fragment must never be allowed to replace a feed.
var ErrTruncated = errors.New("ingest: response body is truncated")

// maxRedirects is the redirect budget. A source that redirects more than this is a
// misconfiguration or a loop; either way the answer is the same.
const maxRedirects = 5

// Conditions are the validators from the last successful fetch, so a fetch can ask "has this
// changed?" before transferring anything.
type Conditions struct {
	ETag         string
	LastModified string
}

// Response is one completed fetch.
type Response struct {
	Body         []byte
	Status       int
	Bytes        int64
	ETag         string
	LastModified string
	// NotModified is true for a 304 answer to a conditional request: the source has not
	// changed, and Body is empty on purpose.
	NotModified bool
}

// Fetcher is the one HTTP client the ingest path uses. It has no retry loop on purpose:
// retry policy is a decision about observed failure behaviour, not something to invent
// inside a fetch.
type Fetcher struct {
	client    *http.Client
	userAgent string
	maxBytes  int64
}

// NewFetcher builds a Fetcher. version is reported in the user agent so a source operator can
// tell who is fetching.
func NewFetcher(version string, opts ...FetcherOption) *Fetcher {
	f := &Fetcher{
		userAgent: fmt.Sprintf("Aegis-DNS/%s (+https://github.com/nextgridit-team/aegis-dns)", version),
		maxBytes:  DefaultMaxBytes,
	}
	f.client = &http.Client{
		// A separate timeout on the whole exchange, so a source that dribbles bytes cannot
		// hold the sync open for ever even though each read succeeds.
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("ingest: stopped after %d redirects", len(via))
			}
			// Only plain HTTP(S): a redirect to file:// or another scheme is not a source.
			if s := req.URL.Scheme; s != "http" && s != "https" {
				return fmt.Errorf("ingest: redirect to unsupported scheme %q", s)
			}
			return nil
		},
	}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

// FetcherOption configures a Fetcher.
type FetcherOption func(*Fetcher)

// WithMaxBytes lowers the size cap (tests use it; production uses the default).
func WithMaxBytes(n int64) FetcherOption { return func(f *Fetcher) { f.maxBytes = n } }

// Fetch retrieves a source. A non-2xx status is an error; a 304 is a valid NotModified
// answer. The body is read through a limit of cap+1 bytes, so exceeding the cap is detected
// from the stream rather than trusted from a header.
func (f *Fetcher) Fetch(ctx context.Context, url string, cond Conditions) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Response{}, fmt.Errorf("ingest: request %s: %w", url, err)
	}
	req.Header.Set("User-Agent", f.userAgent)
	if cond.ETag != "" {
		req.Header.Set("If-None-Match", cond.ETag)
	}
	if cond.LastModified != "" {
		req.Header.Set("If-Modified-Since", cond.LastModified)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return Response{}, fmt.Errorf("ingest: get %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	out := Response{
		Status:       resp.StatusCode,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
	}
	if resp.StatusCode == http.StatusNotModified {
		out.NotModified = true
		return out, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return out, fmt.Errorf("ingest: get %s: status %d", url, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		// A declared length the stream did not reach, or a chunked transfer whose framing
		// ended early, surfaces here as an unexpected EOF: the transport owns the comparison
		// between a declared Content-Length and the bytes it received, and it reports a body
		// that stops short of it exactly this way. Both mean the same thing: a fragment.
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return out, fmt.Errorf("ingest: read %s: %w (transfer ended before the body was complete)", url, ErrTruncated)
		}
		return out, fmt.Errorf("ingest: read %s: %w", url, err)
	}
	if int64(len(body)) > f.maxBytes {
		return out, fmt.Errorf("ingest: %s: %w (%d bytes)", url, ErrTooLarge, f.maxBytes)
	}
	out.Body = body
	out.Bytes = int64(len(body))
	if len(body) == 0 {
		return out, ErrEmptyBody
	}
	return out, nil
}
