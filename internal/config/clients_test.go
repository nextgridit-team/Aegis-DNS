package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// resolverFixture writes a resolver configuration file that declares the given client
// bindings and returns its path. The rest of the document is the smallest one Validate
// accepts: a snapshot directory that exists, one listener, one upstream, one route.
func resolverFixture(t *testing.T, clients []map[string]any) string {
	t.Helper()
	doc := map[string]any{
		"snapshot": map[string]any{"dir": t.TempDir(), "poll_interval": "500ms"},
		"listeners": []map[string]any{{
			"name": "dns-udp", "address": "127.0.0.1:5353", "protocol": "udp",
			"udp_size": 4096, "read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 128,
		}},
		"upstreams": []map[string]any{{
			"name": "stub", "address": "127.0.0.1:5399", "transport": "udp",
			"pool_size": 1, "timeout": "2s", "weight": 1, "enabled": true,
		}},
		"routes": []map[string]any{{"id": "default", "upstreams": []string{"stub"}}},
	}
	if clients != nil {
		doc["clients"] = clients
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	path := filepath.Join(t.TempDir(), "resolver.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return path
}

// TestLoadClientIdentityReadsTheResolverFile is the point of the whole file-reading exercise:
// the tag universe and the binding ids come from the resolver's own configuration, so the two
// processes cannot describe different clients.
func TestLoadClientIdentityReadsTheResolverFile(t *testing.T) {
	path := resolverFixture(t, []map[string]any{
		{"id": "c-lab", "tag": "lab", "prefixes": []string{"192.0.2.0/24"}},
		{"id": "c-guest", "tag": "guest", "prefixes": []string{"192.0.2.22/32"}},
	})
	id, err := LoadClientIdentity(path)
	if err != nil {
		t.Fatalf("LoadClientIdentity: %v", err)
	}
	if got := strings.Join(id.Tags(), ","); got != "guest,lab" {
		t.Fatalf("tags = %q, want \"guest,lab\"", got)
	}
	if got := strings.Join(id.IDs(), ","); got != "c-lab,c-guest" {
		t.Fatalf("ids = %q, want the file's order", got)
	}
	if tag, ok := id.TagForID("c-guest"); !ok || tag != "guest" {
		t.Fatalf("TagForID(c-guest) = %q, %v", tag, ok)
	}
	if !id.Declared() {
		t.Fatal("Declared() = false for a file with two bindings")
	}
}

// TestLoadClientIdentityRefusesAMissingFile is the fail-closed start-up: an operator names a
// file that is not there and hears about it once, with the path in the message.
func TestLoadClientIdentityRefusesAMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.json")
	_, err := LoadClientIdentity(path)
	if err == nil {
		t.Fatal("a missing file loaded")
	}
	if !strings.Contains(err.Error(), path) {
		t.Fatalf("error %q does not name the file", err)
	}
}

// TestLoadClientIdentityRefusesAClientlessFile: a file that parses but binds nobody describes
// no tag universe, so every scoped rule would be refused later, one publish at a time. It is a
// start-up error naming the file instead.
func TestLoadClientIdentityRefusesAClientlessFile(t *testing.T) {
	path := resolverFixture(t, nil)
	_, err := LoadClientIdentity(path)
	if err == nil {
		t.Fatal("a file with no clients[] bindings was accepted")
	}
	if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "no clients[] bindings") {
		t.Fatalf("error %q, want the path and the reason", err)
	}
}

// TestLoadClientIdentityRefusesACommaInAnID: a policy's client_ids are stored comma-joined, so
// an id containing a comma could be declared but never named back: it would split into two ids
// and refuse a legitimate binding. The charset is restricted where the id is authored, and the
// refusal says why.
func TestLoadClientIdentityRefusesACommaInAnID(t *testing.T) {
	path := resolverFixture(t, []map[string]any{
		{"id": "c,lab", "tag": "lab", "prefixes": []string{"192.0.2.0/24"}},
	})
	_, err := LoadClientIdentity(path)
	if err == nil {
		t.Fatal("a client id containing a comma was accepted")
	}
	for _, want := range []string{`"c,lab"`, "comma"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %s", err, want)
		}
	}
}

// TestLoadClientIdentityAcceptsReadableIDs: the restriction is a charset, not a naming scheme.
// Dots, underscores, colons and hyphens stay legal because deployed ids use them.
func TestLoadClientIdentityAcceptsReadableIDs(t *testing.T) {
	path := resolverFixture(t, []map[string]any{
		{"id": "lab.office-1_eu:west", "tag": "lab", "prefixes": []string{"192.0.2.0/24"}},
	})
	if _, err := LoadClientIdentity(path); err != nil {
		t.Fatalf("LoadClientIdentity: %v", err)
	}
}

// TestTagsForIDsRefusesAnUnknownID is the defect this closes: an id that resolves to nothing
// must be a refusal naming the id and the ids that do exist, never a silent narrowing to
// nobody (which compiles as everybody).
func TestTagsForIDsRefusesAnUnknownID(t *testing.T) {
	id := NewClientIdentity([]ClientBinding{
		{ID: "c-lab", Tag: "lab", Prefixes: []string{"10.1.0.0/16"}},
		{ID: "c-guest", Tag: "guest", Prefixes: []string{"10.2.0.0/16"}},
	})
	_, err := id.TagsForIDs([]string{"c-lab", "guest"})
	if err == nil {
		t.Fatal("an unknown client id resolved")
	}
	for _, want := range []string{`"guest"`, `"c-lab"`, `"c-guest"`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %s", err, want)
		}
	}
}

// TestTagsForIDsCollapsesSharedTags: two ids may legitimately produce one tag - policy names are
// not client names - and the compiled rule must carry that tag once rather than once per id.
func TestTagsForIDsCollapsesSharedTags(t *testing.T) {
	id := NewClientIdentity([]ClientBinding{
		{ID: "c-vpn-a", Tag: "staff", Prefixes: []string{"10.8.0.0/24"}},
		{ID: "c-vpn-b", Tag: "staff", Prefixes: []string{"10.9.0.0/24"}},
	})
	tags, err := id.TagsForIDs([]string{"c-vpn-b", "c-vpn-a"})
	if err != nil {
		t.Fatalf("TagsForIDs: %v", err)
	}
	if len(tags) != 1 || tags[0] != "staff" {
		t.Fatalf("tags = %v, want [staff]", tags)
	}
}

// TestUnknownIDOnADeploymentWithNoBindingsSaysSo: the message must not be an empty list that
// reads like a bug; it says the deployment binds nothing.
func TestUnknownIDOnADeploymentWithNoBindingsSaysSo(t *testing.T) {
	_, err := ClientIdentity{}.TagsForIDs([]string{"guest"})
	if err == nil || !strings.Contains(err.Error(), "no client ids") {
		t.Fatalf("error = %v, want a message naming that nothing is bound", err)
	}
}

// TestIDsForTagListsEveryClientTheTagCovers is the coverage direction a scoped policy's
// approval is judged on: a tag shared by several bindings covers them all, and the list is
// the membership, sorted, so two readers of one config see one order. An unknown tag covers
// nobody — it is not an error, because the vocabulary, not the caller, decides membership.
func TestIDsForTagListsEveryClientTheTagCovers(t *testing.T) {
	id := NewClientIdentity([]ClientBinding{
		{ID: "desk-18", Tag: "guest", Prefixes: []string{"10.2.0.0/24"}},
		{ID: "desk-17", Tag: "guest", Prefixes: []string{"10.2.1.0/24"}},
		{ID: "laptop-3", Tag: "staff", Prefixes: []string{"10.8.0.0/24"}},
	})
	got := id.IDsForTag("guest")
	if len(got) != 2 || got[0] != "desk-17" || got[1] != "desk-18" {
		t.Fatalf("IDsForTag(guest) = %v, want [desk-17 desk-18]: the tag's whole membership, sorted", got)
	}
	if staff := id.IDsForTag("staff"); len(staff) != 1 || staff[0] != "laptop-3" {
		t.Fatalf("IDsForTag(staff) = %v, want [laptop-3]", staff)
	}
	if unknown := id.IDsForTag("nobody"); unknown != nil {
		t.Fatalf("IDsForTag(unknown) = %v, want nil: a tag no binding carries covers no client", unknown)
	}
}
