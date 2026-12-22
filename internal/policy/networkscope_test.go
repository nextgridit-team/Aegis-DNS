package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// netScoped builds a subdomain NXDOMAIN rule scoped to CIDR prefixes.
func netScoped(id, pattern string, networks ...string) Rule {
	return Rule{
		ID:       id,
		Pattern:  pattern,
		Match:    MatchSubdomains,
		Action:   ActionNXDomain,
		Source:   SourceManual,
		Networks: networks,
	}
}

// mustAddr parses one test address; a typo'd fixture fails the test rather
// than quietly evaluating the zero address.
func mustAddr(t testing.TB, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return a
}

// TestCanonicalNetworksMasksSortsAndDedupe: the canonical form is what the rule id and
// the set digest are taken over, so two spellings of the same scope must reduce to the
// same list — host bits masked, one entry per prefix, in sorted order.
func TestCanonicalNetworksMasksSortsAndDedupe(t *testing.T) {
	got, err := CanonicalNetworks([]string{"2001:db8::1/64", "10.0.0.0/8", "10.0.0.0/8"}, "rules.networks")
	if err != nil {
		t.Fatalf("CanonicalNetworks: %v", err)
	}
	if want := "10.0.0.0/8,2001:db8::/64"; strings.Join(got, ",") != want {
		t.Fatalf("canonical = %q, want %q (masked, deduped, sorted)", strings.Join(got, ","), want)
	}
	if out, err := CanonicalNetworks(nil, "rules.networks"); err != nil || out != nil {
		t.Fatalf("CanonicalNetworks(nil) = %v, %v, want nil, nil", out, err)
	}
}

// TestCanonicalNetworksRefusesWhatDoesNotParse: a scope that does not parse is an
// error naming the entry, never a silently dropped prefix — a rule scoped to a typo'd
// network reads exactly like a working one.
func TestCanonicalNetworksRefusesWhatDoesNotParse(t *testing.T) {
	for _, bad := range []string{"10.0.0.0", "/8", "10.0.0.0/33", "10.0.0.0/-1", "not-a-prefix"} {
		_, err := CanonicalNetworks([]string{"10.0.0.0/8", bad}, "rules.networks")
		var ve *ValueError
		if !errors.As(err, &ve) {
			t.Fatalf("CanonicalNetworks(%q): error = %v, want *ValueError", bad, err)
		}
		if ve.Value != quote(bad) || ve.Field != "rules.networks" {
			t.Fatalf("ValueError = field %q value %q, want rules.networks / %q", ve.Field, ve.Value, quote(bad))
		}
	}
}

// TestParseNetworkRefusesDeadScopes: an IPv4-mapped IPv6 prefix parses as far as
// netip is concerned but never contains a source address, so it is refused naming the
// v4 spelling it means; a zoned address is refused outright. Both would otherwise be
// rules that read like working blocks and match nothing.
func TestParseNetworkRefusesDeadScopes(t *testing.T) {
	_, err := CanonicalNetworks([]string{"::ffff:10.0.0.0/104"}, "rules.networks")
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("mapped prefix: error = %v, want *ValueError", err)
	}
	if !strings.Contains(ve.Reason, "10.0.0.0/8") {
		t.Fatalf("reason = %q, want it to name the v4 spelling \"10.0.0.0/8\"", ve.Reason)
	}
	if _, err := CanonicalNetworks([]string{"2001:db8::%eth0/64"}, "rules.networks"); err == nil {
		t.Fatal("a zoned prefix parsed; it never matches a source address")
	}
	// The catch-all prefixes parse: a rule scoped to every address of a family is a
	// real (if redundant) scope, not a typo.
	if _, err := CanonicalNetworks([]string{"0.0.0.0/0", "::/0"}, "rules.networks"); err != nil {
		t.Fatalf("catch-all prefixes: %v", err)
	}
}

// TestRestrictNetworksFillsAnUnscopedRule: the policy-level scope reaching a rule that
// carries none, canonicalised.
func TestRestrictNetworksFillsAnUnscopedRule(t *testing.T) {
	r := netScoped("id", "x.test")
	if err := RestrictNetworks(&r, []string{"10.0.0.1/8", "2001:db8::/64"}); err != nil {
		t.Fatalf("RestrictNetworks: %v", err)
	}
	if want := "10.0.0.0/8,2001:db8::/64"; strings.Join(r.Networks, ",") != want {
		t.Fatalf("networks = %q, want %q (canonical)", strings.Join(r.Networks, ","), want)
	}
}

// TestRestrictNetworksNeverWidensTheRule: the composition rule — a policy narrowed to
// one network cannot re-scope one of its rules to a different one.
func TestRestrictNetworksNeverWidensTheRule(t *testing.T) {
	r := netScoped("id", "x.test", "10.0.0.0/8", "192.168.0.0/16")
	if err := RestrictNetworks(&r, []string{"10.0.0.0/8", "172.16.0.0/12"}); err != nil {
		t.Fatalf("RestrictNetworks: %v", err)
	}
	if got := strings.Join(r.Networks, ","); got != "10.0.0.0/8" {
		t.Fatalf("networks = %q, want \"10.0.0.0/8\"", got)
	}
}

// TestRestrictNetworksRefusesAnEmptyIntersection: a rule left with no scope would be a
// block that can never fire, which reads exactly like a working one — so both sides are
// named and the rule is left untouched.
func TestRestrictNetworksRefusesAnEmptyIntersection(t *testing.T) {
	r := netScoped("id", "x.test", "10.0.0.0/8")
	err := RestrictNetworks(&r, []string{"192.168.0.0/16"})
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v, want *ValueError", err)
	}
	if !strings.Contains(ve.Reason, "10.0.0.0/8") || !strings.Contains(ve.Reason, "192.168.0.0/16") {
		t.Fatalf("reason = %q, want both scopes named", ve.Reason)
	}
	if got := strings.Join(r.Networks, ","); got != "10.0.0.0/8" {
		t.Fatalf("rule was rewritten to %q on a refusal", got)
	}
}

// TestRestrinctNetworksWithoutAScopeLeavesTheRuleAlone is the unchanged case.
func TestRestrictNetworksWithoutAScopeLeavesTheRuleAlone(t *testing.T) {
	r := netScoped("id", "x.test", "10.0.0.0/8")
	if err := RestrictNetworks(&r, nil); err != nil {
		t.Fatalf("RestrictNetworks: %v", err)
	}
	if got := strings.Join(r.Networks, ","); got != "10.0.0.0/8" {
		t.Fatalf("networks = %q, want \"10.0.0.0/8\"", got)
	}
}

// TestCompileCanonicalisesTheNetworkScope: the author's spelling and the compiler's
// canonical form must be the same rule — the content hash is taken over the canonical
// encoding, so an unmasked or unordered spelling would otherwise mint a new set hash
// (a "new" rule in every diff) for a scope that means the same thing.
func TestCompileCanonicalisesTheNetworkScope(t *testing.T) {
	sloppy := []Rule{netScoped("same", "ads.test", "2001:db8::1/64", "10.9.9.9/8")}
	clean := []Rule{netScoped("same", "ads.test", "10.0.0.0/8", "2001:db8::/64")}
	s1, err := Compile(CompileSpec{Generation: 1, Compiler: "test", Rules: sloppy})
	if err != nil {
		t.Fatalf("Compile sloppy: %v", err)
	}
	s2, err := Compile(CompileSpec{Generation: 1, Compiler: "test", Rules: clean})
	if err != nil {
		t.Fatalf("Compile clean: %v", err)
	}
	if s1.Rules[0].Networks[0] != "10.0.0.0/8" || s1.Rules[0].Networks[1] != "2001:db8::/64" {
		t.Fatalf("stored networks = %v, want the canonical list", s1.Rules[0].Networks)
	}
	h1, err := ContentHash(s1.Rules)
	if err != nil {
		t.Fatalf("ContentHash sloppy: %v", err)
	}
	h2, err := ContentHash(s2.Rules)
	if err != nil {
		t.Fatalf("ContentHash clean: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("content hashes differ (%s vs %s): the same scope in two spellings is two sets", h1, h2)
	}
}

// TestCompileRefusesAnUnparseableNetwork: the compiler is the one function both planes
// run, so a scope the compiler refuses stops the write and the publish, not just one.
func TestCompileRefusesAnUnparseableNetwork(t *testing.T) {
	_, err := Compile(CompileSpec{Generation: 1, Compiler: "test",
		Rules: []Rule{netScoped("id", "x.test", "10.0.0.0/8", "nonsense")}})
	var ve *ValueError
	if !errors.As(err, &ve) {
		t.Fatalf("Compile: error = %v, want *ValueError", err)
	}
	if ve.Field != "rules[0].networks" {
		t.Fatalf("field = %q, want rules[0].networks", ve.Field)
	}
}

// TestNetworkScopedRulesFireOnlyForTheirSource is the network-scope table: every row is
// a direction the scope could leak in — an outside address seeing a scoped rule, an
// in-scope address missing it, an unknown address treated as in-scope.
func TestNetworkScopedRulesFireOnlyForTheirSource(t *testing.T) {
	set := mustCompile(t, []Rule{
		netScoped("block-all", "everyone.test"),
		netScoped("block-lab", "labonly.test", "203.0.113.0/24", "2001:db8:1::/64"),
	})
	cases := []struct {
		qname   string
		addr    string
		want    Action
		wantID  string
		comment string
	}{
		{"everyone.test", "198.51.100.7", ActionNXDomain, "block-all", "unscoped rule applies to any source"},
		{"labonly.test", "203.0.113.7", ActionNXDomain, "block-lab", "an address inside the v4 prefix sees the rule"},
		{"labonly.test", "2001:db8:1::7", ActionNXDomain, "block-lab", "an address inside the v6 prefix sees the rule"},
		{"labonly.test", "198.51.100.7", ActionAllow, "", "an address outside every prefix does not"},
		{"labonly.test", "203.0.114.7", ActionAllow, "", "the neighbouring /24 does not"},
		{"labonly.test", "2001:db8:2::7", ActionAllow, "", "the neighbouring v6 /64 does not"},
		{"labonly.test", "", ActionAllow, "", "an unknown address hides the rule (fail-closed read of unknown)"},
		{"everyone.test", "", ActionNXDomain, "block-all", "an unknown address still sees unscoped rules"},
	}
	for _, tc := range cases {
		var a netip.Addr
		if tc.addr != "" {
			a = mustAddr(t, tc.addr)
		}
		got := Evaluate(set, MatchInput{QName: tc.qname, Now: base, SourceAddr: a})
		if got.Action != tc.want {
			t.Errorf("%s from %q: action = %s, want %s (%s)", tc.qname, tc.addr, got.Action, tc.want, tc.comment)
		}
		if (tc.wantID == "") != (got.RuleID == "") {
			t.Errorf("%s from %q: rule = %q, want %q (%s)", tc.qname, tc.addr, got.RuleID, tc.wantID, tc.comment)
		}
	}
}

// TestAFourInSixSourceAddressSeesTheV4Rule: the shipped wildcard listener reports IPv4
// peers as 4-in-6, and Contains is family-strict — the scope check must unmap or every
// IPv4 network scope is inert on a dual-stack resolver.
func TestAFourInSixSourceAddressSeesTheV4Rule(t *testing.T) {
	set := mustCompile(t, []Rule{netScoped("block-lab", "labonly.test", "203.0.113.0/24")})
	a, err := netip.ParseAddr("::ffff:203.0.113.7")
	if err != nil {
		t.Fatalf("ParseAddr: %v", err)
	}
	got := Evaluate(set, MatchInput{QName: "labonly.test", Now: base, SourceAddr: a})
	if got.Action != ActionNXDomain {
		t.Fatalf("action = %s, want NXDomain: the 4-in-6 spelling hid the v4 scope", got.Action)
	}
}

// TestNetworkScopeIntersectsWithClientScope: a rule carrying both scopes is visible
// only when both hold — neither scope widens the other, and the unknown form of either
// hides the rule.
func TestNetworkScopeIntersectsWithClientScope(t *testing.T) {
	r := scoped("both", "both.test", "lab")
	r.Networks = []string{"203.0.113.0/24"}
	set, err := Compile(CompileSpec{Generation: 1, Compiler: "test", Rules: []Rule{r}, Tags: []string{"lab", "guest"}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	lab := mustAddr(t, "203.0.113.7")
	labOutside := mustAddr(t, "198.51.100.7")
	cases := []struct {
		tag, addr string
		addrVal   netip.Addr
		want      Action
		comment   string
	}{

		{"lab", "203.0.113.7", lab, ActionNXDomain, "tag and address both in scope: the rule fires"},
		{"lab", "198.51.100.7", labOutside, ActionAllow, "right tag, wrong network: hidden"},
		{"guest", "203.0.113.7", lab, ActionAllow, "wrong tag, right network: hidden"},
		{"", "203.0.113.7", lab, ActionAllow, "unknown tag, right network: hidden (tag index narrows first)"},
	}
	for _, tc := range cases {
		got := Evaluate(set, MatchInput{QName: "both.test", Now: base, ClientTag: tc.tag, SourceAddr: tc.addrVal})
		if got.Action != tc.want {
			t.Errorf("tag %q addr %s: action = %s, want %s (%s)", tc.tag, tc.addr, got.Action, tc.want, tc.comment)
		}
	}
}

// TestEvaluateRefusesASetWhoseScopesWereNotCompiled: a decoded SnapshotFile carries no
// parsed scope table. Answering it would apply a scoped rule to every source — the
// fail-open direction — so the call panics with a message naming the mistake instead.
func TestEvaluateRefusesASetWhoseScopesWereNotCompiled(t *testing.T) {
	set := mustCompile(t, []Rule{netScoped("id", "x.test", "10.0.0.0/8")})
	decoded := *set
	decoded.netScopes = nil
	in := mustAddr(t, "10.1.2.3")
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("Evaluate answered from a set whose network scopes were never compiled")
		}
		if msg, ok := r.(string); !ok || !strings.Contains(msg, "call Compile first") {
			t.Fatalf("panic = %v, want it to name Compile", r)
		}
	}()
	_ = Evaluate(&decoded, MatchInput{QName: "x.test", Now: base, SourceAddr: in})
}

// BenchmarkEvaluateNetworkScope is the cost claim the design rests on: the scope check
// is a map lookup over Compile-parsed prefixes, so a set whose rules are network-scoped
// answers in the same shape as the unscoped set — no CIDR parse per query.
func BenchmarkEvaluateNetworkScope(b *testing.B) {
	rules := make([]Rule, 0, 200)
	for i := 0; i < 200; i++ {
		r := netScoped(fmt.Sprintf("net-%03d", i), fmt.Sprintf("host%d.test", i))
		r.Networks = []string{"10.0.0.0/8", "2001:db8:1::/64"}
		rules = append(rules, r)
	}
	set, err := Compile(CompileSpec{Generation: 1, Compiler: "bench", Rules: rules})
	if err != nil {
		b.Fatalf("Compile: %v", err)
	}
	src := mustAddr(b, "10.1.2.3")
	in := MatchInput{QName: "host199.test", Now: base, SourceAddr: src}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ev := Evaluate(set, in); ev.Action != ActionNXDomain {
			b.Fatalf("action = %s, want the scoped rule to fire", ev.Action)
		}
	}
}
