package config

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ClientIdentity is the client vocabulary one config file declares: the distinct tags its
// clients[] bindings produce, and the tag each binding id resolves to.
//
// It is here because two processes need the same vocabulary and only one of them reads the
// file. The resolver binds clients[] and answers each source address with a tag; the
// management plane compiles policies against the tag universe and resolves a policy's
// client_ids through the binding ids. Handing the second process the same file, rather than
// a second copy of the list in its own configuration, is what keeps the two from drifting: a
// tag the resolver answers with is exactly a tag the compiler accepts, and an id a policy
// names is exactly an id some source resolves to.
//
// The zero value declares nothing — no tags, no ids — and every method is safe on it.
type ClientIdentity struct {
	tags       []string            // distinct tags, sorted
	ids        []string            // binding ids, in the order the file declares them
	tagByID    map[string]string   // binding id -> tag
	prefixByID map[string][]string // binding id -> the prefixes it binds, as declared
}

// NewClientIdentity derives the identity from clients[] bindings. The bindings are expected
// to be the validated ones a Load produced; a binding with no tag is skipped rather than
// contributing an empty tag, because no source can carry one.
func NewClientIdentity(bindings []ClientBinding) ClientIdentity {
	out := ClientIdentity{tagByID: make(map[string]string, len(bindings)), prefixByID: make(map[string][]string, len(bindings))}
	seen := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		if b.Tag == "" {
			continue
		}
		if b.ID != "" {
			if _, dup := out.tagByID[b.ID]; !dup {
				out.ids = append(out.ids, b.ID)
			}
			out.tagByID[b.ID] = b.Tag
			// Keep every spelling the binding declares, even ones shared with other
			// bindings: a replay wants the prefixes the client's sources sit in, and
			// deduping here would quietly narrow them.
			out.prefixByID[b.ID] = append(out.prefixByID[b.ID], b.Prefixes...)
		}
		if !seen[b.Tag] {
			seen[b.Tag] = true
			out.tags = append(out.tags, b.Tag)
		}
	}
	sort.Strings(out.tags)
	return out
}

// Declared reports whether this identity names any client at all. It is the distinction
// between "this deployment has a client vocabulary" and "nobody configured one", which is
// the difference between a scoped request that can be honoured and one that must be refused
// with an explanation rather than stored and ignored.
func (c ClientIdentity) Declared() bool { return len(c.tags) > 0 }

// Tags returns the distinct tags, sorted: the universe a scoped rule may name.
func (c ClientIdentity) Tags() []string {
	if len(c.tags) == 0 {
		return nil
	}
	return append([]string(nil), c.tags...)
}

// IDs returns the binding ids in the order the file declares them, for messages that tell an
// operator which ids exist.
func (c ClientIdentity) IDs() []string {
	if len(c.ids) == 0 {
		return nil
	}
	return append([]string(nil), c.ids...)
}

// TagForID resolves one binding id to the tag it produces.
func (c ClientIdentity) TagForID(id string) (string, bool) {
	tag, ok := c.tagByID[id]
	return tag, ok
}

// PrefixesForID returns the prefixes a binding id declares, as declared: the CIDR
// (or bare address) strings from clients[]. It is nil for an id no binding names,
// including on the zero identity — a sample whose client has no prefixes is
// replayed with no address, and a network-scoped rule does not admit it, which
// is the honest answer for a source whose network was never recorded.
func (c ClientIdentity) PrefixesForID(id string) []string {
	ps := c.prefixByID[id]
	if len(ps) == 0 {
		return nil
	}
	return append([]string(nil), ps...)
}

// PrefixesForTag returns the prefixes every binding producing tag declares — the
// union, in declaration order, deduplicated. It is the reconstruction a replay
// runs when a recorded query names the client's tag but not its binding id: the
// tag is what the data plane logs, and the bindings that produce it are the
// networks that client can ask from. It is nil for a tag no binding produces,
// including on the zero identity.
func (c ClientIdentity) PrefixesForTag(tag string) []string {
	if tag == "" || len(c.ids) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, id := range c.ids {
		if c.tagByID[id] != tag {
			continue
		}
		for _, p := range c.prefixByID[id] {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// IDsForTag answers the other direction: which clients a tag covers. Shared tags are legal,
// so this is the list that says a policy naming one client also governs every other client
// carrying the same tag — the coverage an operator must see before approving a scoped
// policy, not just the ids the policy happened to name. Sorted so two readers of the same
// config list them in one order.
func (c ClientIdentity) IDsForTag(tag string) []string {
	if tag == "" || len(c.ids) == 0 {
		return nil
	}
	var out []string
	for _, id := range c.ids {
		if c.tagByID[id] == tag {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// TagsForIDs resolves a policy's client_ids into the distinct tags their bindings produce,
// sorted. Every id must resolve: an id with no binding would otherwise narrow nothing, and a
// policy that asked for one client would apply to every client — the failure this whole
// mechanism exists to prevent. Several ids that share a tag produce that tag once.
func (c ClientIdentity) TagsForIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seenTag := make(map[string]bool, len(ids))
	seenID := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || seenID[id] {
			continue
		}
		seenID[id] = true
		tag, ok := c.tagByID[id]
		if !ok {
			return nil, fmt.Errorf("%s is not a client id any clients[] binding declares; this deployment binds %s",
				strconv.Quote(id), c.boundIDs())
		}
		if seenTag[tag] {
			continue
		}
		seenTag[tag] = true
		out = append(out, tag)
	}
	sort.Strings(out)
	return out, nil
}

// boundIDs renders the ids this identity declares for an error message, or says there are
// none. It quotes each id so an operator can match it against the file.
func (c ClientIdentity) boundIDs() string {
	if len(c.ids) == 0 {
		return "no client ids"
	}
	quoted := make([]string, len(c.ids))
	for i, id := range c.ids {
		quoted[i] = strconv.Quote(id)
	}
	return strings.Join(quoted, ", ")
}

// LoadClients reads the resolver's configuration file and returns both the client identity
// it declares and the bindings it declares them from. It is one read of one file, so the
// identity the compiler compiles against and the index the evidence intake resolves
// through can never disagree about what the file said - which is what keeps a client
// entity's stamp the same client the answer path would stamp for the same address. It
// fails closed for the same reasons LoadClientIdentity does.
func LoadClients(path string) (ClientIdentity, []ClientBinding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ClientIdentity{}, nil, newErr(path, strconv.Quote(path), err.Error(), err)
	}
	// decodeFile rather than Load: this reads the file the resolver reads, not this
	// process's overrides of it. Clients[] has no environment address, so an override could
	// never change the bindings — but an unrelated AEGIS_* variable set here and not there
	// would fail the load, which would be a start-up failure describing the wrong problem.
	cfg, err := decodeFile(bytes.NewReader(raw))
	if err != nil {
		return ClientIdentity{}, nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return ClientIdentity{}, nil, fmt.Errorf("%s: %w", path, err)
	}
	if !cfg.declaresClients() {
		return ClientIdentity{}, nil, fmt.Errorf("%s: defines no clients[] bindings: without one no source can carry a tag, so a scoped rule could never fire", path)
	}
	return NewClientIdentity(cfg.Clients), cfg.Clients, nil
}

// LoadClientIdentity reads the resolver's configuration file and derives the client identity
// it declares. It is how the management plane learns the tag universe, and it fails closed:
// a file that cannot be read, does not parse, fails validation, or declares no client
// binding is an error naming the file and the reason. A process that started without a
// vocabulary would refuse every scoped write one request at a time; an operator has to see
// this once, at start-up, not on every publish.
func LoadClientIdentity(path string) (ClientIdentity, error) {
	id, _, err := LoadClients(path)
	return id, err
}

// declaresClients reports whether any binding in the file carries a tag.
func (c *Config) declaresClients() bool {
	for _, b := range c.Clients {
		if b.Tag != "" {
			return true
		}
	}
	return false
}
