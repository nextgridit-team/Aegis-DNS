package audit

import (
	"testing"
	"time"
)

// chain builds a valid chain of n entries with the same arithmetic storage uses.
func chain(n int) []Entry {
	out := make([]Entry, 0, n)
	var prev Hash
	for i := 0; i < n; i++ {
		e := Entry{
			ID: "aud_" + string(rune('a'+i)), Seq: int64(i + 1), At: time.Unix(int64(i), 0).UTC(),
			ActorID: "agent", Transport: "rest", Scope: "admin",
			Route: "POST /api/v1/policies", Action: "policy.create",
			ObjectType: "policy", ObjectID: "p", Outcome: OutcomeAllowed,
		}
		if prev != "" {
			p := prev
			e.PrevHash = &p
		}
		e.Hash = ComputeHash(prev, e)
		prev = e.Hash
		out = append(out, e)
	}
	return out
}

func TestVerifyChainAcceptsAGenuineChain(t *testing.T) {
	entries := chain(5)
	if broken, intact := VerifyChain(entries); !intact {
		t.Fatalf("genuine chain reported broken at %q", broken)
	}
	if entries[2].PrevHash == nil || *entries[2].PrevHash != entries[1].Hash {
		t.Fatal("test chain does not link: fixture is wrong")
	}
}

// A changed field is the tampering an audit log exists to catch.
func TestVerifyChainReportsTheEditedEntry(t *testing.T) {
	entries := chain(5)
	entries[3].Reason = "edited after the fact"
	if broken, intact := VerifyChain(entries); intact || broken != entries[3].ID {
		t.Fatalf("broken = %q intact = %v, want %q and false", broken, intact, entries[3].ID)
	}
}

// Removing a row in the middle is the other tamper shape: the survivor's PrevHash no longer
// names its predecessor's hash, so the break is reported at the survivor.
func TestVerifyChainReportsADeletedEntry(t *testing.T) {
	entries := chain(5)
	gapped := append(append([]Entry{}, entries[:2]...), entries[3:]...)
	broken, intact := VerifyChain(gapped)
	if intact || broken != entries[3].ID {
		t.Fatalf("broken = %q intact = %v, want %q and false", broken, intact, entries[3].ID)
	}
}
