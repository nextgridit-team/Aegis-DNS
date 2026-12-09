package intelligence

import (
	"strings"
	"testing"
)

// TestEveryDialectBuilds is what makes Dialects the authority rather than a second list: every
// shape the faces advertise must select an adapter here, and a shape that is not advertised
// must be refused. A face offering a dialect with no parser is a registration this build would
// accept and then fail to sync.
func TestEveryDialectBuilds(t *testing.T) {
	for _, dialect := range Dialects {
		a, err := NewByDialect(dialect, strings.NewReader("0.0.0.0 a.example.com\n"), Source{ID: "t"})
		if err != nil {
			t.Fatalf("advertised dialect %q does not build an adapter: %v", dialect, err)
		}
		if a == nil {
			t.Fatalf("advertised dialect %q built a nil adapter", dialect)
		}
		if !Parseable(dialect) {
			t.Fatalf("Dialects carries %q but Parseable says no", dialect)
		}
	}
	if _, err := NewByDialect("bogus", strings.NewReader(""), Source{ID: "t"}); err == nil {
		t.Fatal("an unadvertised dialect built an adapter instead of being refused")
	}
	if Parseable("bogus") {
		t.Fatal("Parseable accepted an unadvertised dialect")
	}
}

// TestHistoricalAliasesStillBuild keeps the shapes an earlier build could store readable: they
// are not advertised, but a row carrying one must sync as what it always meant rather than
// failing forever.
func TestHistoricalAliasesStillBuild(t *testing.T) {
	for _, dialect := range []string{"", "auto", "adblockplus"} {
		if _, err := NewByDialect(dialect, strings.NewReader(""), Source{ID: "t"}); err != nil {
			t.Fatalf("stored dialect %q no longer builds an adapter: %v", dialect, err)
		}
	}
}
