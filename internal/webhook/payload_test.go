package webhook

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/events"
)

// TestSignIsStableAndTamperEvident pins the signature contract a receiver builds against: the
// same four inputs produce the same v1= value, and a change to any one of them — id, timestamp,
// body, secret — is a different signature.
func TestSignIsStableAndTamperEvident(t *testing.T) {
	body := []byte(`{"id":"whd-1","event":{"type":"feed.stale"}}`)
	a := Sign("secret", "whd-1", "1700000000", body)
	b := Sign("secret", "whd-1", "1700000000", body)
	if a != b || !strings.HasPrefix(a, "v1=") {
		t.Fatalf("signature unstable or unversioned: %q vs %q", a, b)
	}
	for name, got := range map[string]string{
		"secret":    Sign("other", "whd-1", "1700000000", body),
		"id":        Sign("secret", "whd-2", "1700000000", body),
		"timestamp": Sign("secret", "whd-1", "1700000001", body),
		"body":      Sign("secret", "whd-1", "1700000000", append(body, ' ')),
	} {
		if got == a {
			t.Fatalf("changing the %s did not change the signature", name)
		}
	}
	if !Verify("secret", "whd-1", "1700000000", body, a) {
		t.Fatal("Verify rejected the signature Sign produced")
	}
	if Verify("secret", "whd-1", "1700000000", body, b+"00") {
		t.Fatal("Verify accepted a tampered signature")
	}
}

// TestBuildEnvelopeFreezesAndStrips pins two properties of the bytes a receiver sees: the same
// event always produces the same bytes (the signature holds for every retry), and client keys
// are absent unless the subscription asked for them.
func TestBuildEnvelopeFreezesAndStrips(t *testing.T) {
	at := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	ev := events.Event{
		Type: "feed.stale", Sequence: 42,
		At:      at,
		Payload: json.RawMessage(`{"feed_id":"feed-1","client_id":"c-9","nested":{"clients":["a"],"client_tag":"x","kept":1}}`),
	}

	plain, err := BuildEnvelope("whd-1", at, ev)
	if err != nil {
		t.Fatalf("BuildEnvelope: %v", err)
	}
	again, err := BuildEnvelope("whd-1", at, ev)
	if err != nil {
		t.Fatalf("BuildEnvelope again: %v", err)
	}
	if !bytes.Equal(plain, again) {
		t.Fatalf("envelope is not frozen:\n%s\n%s", plain, again)
	}
	if strings.Contains(string(plain), "client_id") || strings.Contains(string(plain), "client_tag") ||
		strings.Contains(string(plain), "clients") {
		t.Fatalf("client data leaked into a stripped envelope: %s", plain)
	}
	if !strings.Contains(string(plain), "feed-1") || !strings.Contains(string(plain), `"kept":1`) {
		t.Fatalf("stripping removed non-client data: %s", plain)
	}
	var env Envelope
	if err := json.Unmarshal(plain, &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.ID != "whd-1" || env.Event.Type != "feed.stale" || env.Event.Sequence != 42 {
		t.Fatalf("envelope lost its self-contained fields: %+v", env)
	}

	full, err := BuildEnvelopeWithClientData("whd-1", at, ev)
	if err != nil {
		t.Fatalf("BuildEnvelope include: %v", err)
	}
	if !strings.Contains(string(full), "client_id") || !strings.Contains(string(full), "clients") {
		t.Fatalf("include_client_data did not carry client data: %s", full)
	}
}

// TestHTTPSenderSignsWhatItSends proves the wire contract end to end against a live server:
// the headers carry the delivery id, the timestamp and a signature that Verify accepts over the
// exact body the server received. This is the recipe a receiver follows, executed by the sender
// itself.
func TestHTTPSenderSignsWhatItSends(t *testing.T) {
	var gotHeaders http.Header
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		gotBody = body
		w.WriteHeader(200)
	}))
	defer srv.Close()

	sub := subFor(srv.URL)
	d := deliveryFor(sub, "whd-1")
	status, err := HTTPSender{RequestTimeout: 2 * time.Second}.Send(t.Context(), sub, d)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if status != 200 {
		t.Fatalf("status = %d", status)
	}
	id := gotHeaders.Get(HeaderDeliveryID)
	ts := gotHeaders.Get(HeaderTimestamp)
	if id != "whd-1" || ts == "" {
		t.Fatalf("headers: id=%q ts=%q", id, ts)
	}
	if got := gotHeaders.Get(HeaderSignature); !Verify(sub.Secret, id, ts, gotBody, got) {
		t.Fatalf("signature %q does not verify over the received body %q", got, gotBody)
	}
}

// TestHTTPSenderDoesNotFollowRedirects proves the redirect policy: a 3xx is the attempt's
// result, not an instruction. A public endpoint that answers with a redirect to a private
// address never produces a second connection.
func TestHTTPSenderDoesNotFollowRedirects(t *testing.T) {
	hits := 0
	var redirectSeen bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if strings.HasPrefix(r.URL.Path, "/redirect") {
			redirectSeen = true
			// Where this points is the attacker's choice; the sender must not go there.
			w.Header().Set("Location", "http://127.0.0.1:1/landed")
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	sub := subFor(srv.URL + "/redirect")
	d := deliveryFor(sub, "whd-r")
	status, err := HTTPSender{RequestTimeout: 2 * time.Second}.Send(t.Context(), sub, d)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if status != 302 || !redirectSeen {
		t.Fatalf("status = %d, redirect seen = %v; want the 3xx surfaced, no follow", status, redirectSeen)
	}
	if hits != 1 {
		t.Fatalf("server saw %d requests, want 1 (no follow)", hits)
	}
}

// TestHTTPSenderRefusesLoopbackDial proves the address policy is on the dial even when the
// subscription forgot to set the flag: a loopback URL is refused at connection time, which is
// where a re-resolved name would be caught too.
func TestHTTPSenderRefusesLoopbackDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	sub := subFor(srv.URL)
	sub.AllowPrivateAddress = false
	d := deliveryFor(sub, "whd-x")
	_, err := HTTPSender{RequestTimeout: 2 * time.Second}.Send(t.Context(), sub, d)
	if err == nil {
		t.Fatal("a loopback dial was allowed without allow_private_addresses")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("refusal did not name the policy: %v", err)
	}
}
