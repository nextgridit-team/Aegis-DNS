package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// eventHeartbeat is how often an idle stream writes a comment line. A proxy that sees no
// bytes for a minute severs the connection, and a subscriber that reconnects every minute
// looks like a client that cannot keep up.
const eventHeartbeat = 15 * time.Second

// handleEvents streams events as Server-Sent Events.
//
// This handler is a transport and nothing else: the backlog and the cursor question are
// answered by app.Events.ListEvents, the scope check happens inside it, and the live tail is
// app.Events.Subscribe. It decides two things a stream needs and a request does not: when to
// flush, and when to give up on a client that went away.
//
// Resumption is `Last-Event-ID` (the SSE standard header, carrying the sequence of the last
// event the client saw) or `?since=`. Both are the same cursor, and when it has already been
// evicted the stream says so in an `aegis.stream` frame instead of silently starting later
// (M4 criterion 7).
//
// `?follow=0` answers the retained backlog and closes. That is what a test or a batch agent
// uses; it is also how a client that only wants "what happened" avoids holding a socket.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since := eventCursor(r)
	follow := q.Get("follow") != "0" && q.Get("follow") != "false"

	page, err := s.Services.Events.ListEvents(r.Context(), app.EventFilter{
		Since: since,
		Type:  q.Get("type"),
		Limit: queryInt(r, "limit"),
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeProblem(w, r, app.Internal("this server cannot stream: the response writer does not flush"))
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// The first frame describes the stream, not an event: it carries no id, so a client
	// resuming later never treats it as a position.
	if err := writeSSE(w, "", "aegis.stream", map[string]any{
		"truncated": page.Truncated,
		"latest":    page.Latest,
		"dropped":   page.Dropped,
		"following": follow,
	}); err != nil {
		return
	}
	for _, ev := range page.Events {
		if err := writeEvent(w, ev); err != nil {
			return
		}
	}
	flusher.Flush()
	if !follow {
		return
	}

	sub, err := s.Services.Events.Subscribe(r.Context())
	if err != nil {
		// Headers are already sent, so this is a stream frame rather than a status code.
		_ = writeSSE(w, "", "aegis.stream", map[string]any{"error": streamError(err)})
		flusher.Flush()
		return
	}
	defer sub.Close()

	heartbeat := time.NewTicker(eventHeartbeat)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-sub.C():
			if !open {
				// The subscription ended for a reason worth naming: a slow subscriber is
				// closed rather than silently truncated.
				_ = writeSSE(w, "", "aegis.stream", map[string]any{
					"closed":  true,
					"reason":  sub.Reason(),
					"dropped": sub.Dropped(),
				})
				flusher.Flush()
				return
			}
			if err := writeEvent(w, ev); err != nil {
				return
			}
			flusher.Flush()
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// streamError renders a service error for a stream frame. Headers are gone by then, so the
// body has to carry the same vocabulary a problem+json would have.
func streamError(err error) map[string]any {
	out := map[string]any{"code": app.CodeOf(err)}
	var ae *app.Error
	if errors.As(err, &ae) {
		out["detail"] = ae.Detail
		if ae.Need != "" {
			out["need"] = ae.Need
		}
	} else {
		out["code"] = app.CodeInternal
	}
	return out
}

// eventCursor reads the resume point: the standard Last-Event-ID header first, then ?since.
// A malformed cursor is treated as "from the start" rather than an error, because the
// alternative is a client that can never reconnect after one bad id.
func eventCursor(r *http.Request) uint64 {
	raw := r.Header.Get("Last-Event-ID")
	if raw == "" {
		raw = r.URL.Query().Get("since")
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func writeEvent(w http.ResponseWriter, ev events.Event) error {
	return writeSSE(w, strconv.FormatUint(ev.Sequence, 10), ev.Type, ev)
}

func writeSSE(w http.ResponseWriter, id, typ string, data any) error {
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if id != "" {
		if _, err := fmt.Fprintf(w, "id: %s\n", id); err != nil {
			return err
		}
	}
	if typ != "" {
		if _, err := fmt.Fprintf(w, "event: %s\n", typ); err != nil {
			return err
		}
	}
	// A JSON body is one line by construction, so no data line continuation is needed.
	_, err = fmt.Fprintf(w, "data: %s\n\n", body)
	return err
}
