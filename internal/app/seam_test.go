package app

// The service layer sits on repository interfaces it declares itself, so the SQLite store is one
// implementation behind them and a second backend is meant to be another - a driver package and a
// migration tree, not a rewrite of this package. That holds only while no service names the
// backend's own entry points: a single `storage.Store` field or `storage.Open` call is enough to
// make the second backend a rewrite instead of a package.
//
// The test reads the package's own source and fails on any qualified use of the storage package
// that is not on the list below. The list is what makes this a rule rather than a snapshot: a new
// value type has to be added by hand, so the diff says "the service layer now needs to know about
// this", which is the moment a reviewer can ask whether the seam moved. Denying the driver names
// outright means the concrete store cannot be added to the list by accident.
//
// What it does not see, because it reads this package's files and nothing else: a backend opened in
// another package and handed in as an interface value or an empty interface field, a package beneath
// this one, and a dot-import, which turns every call into an unqualified name rather than a selector.
// The dot-import is not reachable here today because two of the names this package declares collide
// with the storage package's, so the compiler refuses it first.
//
// The first two are visible in a review of the wiring and the third in a review of an import block,
// neither in this package's source, and naming them here keeps the guard from being read as a
// stronger claim than it makes.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

const storageImportPath = "github.com/nextgridit-team/aegis-dns/internal/storage"

// storageNamesInServiceLayer is every identifier this package may take from the storage package:
// row and record values it passes across the seam, the input types it constructs, and the sentinel
// errors it maps. Nothing here is a handle on a database.
var storageNamesInServiceLayer = []string{
	"ApprovalApproved",
	"ApprovalPending",
	"ApprovalRejected",
	"ApprovalRow",
	"AuditListFilter",
	"ClientActivity",
	"Cursor",
	"DomainClientsFilter",
	"EvidenceEntityRow",
	"EvidenceRow",
	"ErrFeedNameTaken",
	"ErrFindingClosed",
	"ErrNoAuditEntry",
	"ErrNoFeed",
	"ErrFindingWithoutClient",
	"ErrNewerFinding",
	"ErrNoFinding",
	"ErrNoFindingMark",
	"ErrTooManyFindingMarks",
	"ErrNoQuery",
	"ErrNoSuchApproval",
	"ErrNoSuchPolicy",
	"ErrNoSuchPolicyVersion",
	"ErrNoSuchToken",
	"ErrNoSuchWebhook",
	"Feed",
	"FeedNameTakenError",
	"FindingAcknowledged",
	"FindingClosed",
	"FindingFilter",
	"FindingMark",
	"FindingMarkCursor",
	"FindingRow",
	"FindingCursor",
	"CloseReasonOperator",
	"Format",
	"IdempotentComplete",
	"IdempotentRecord",
	"LicenseError",
	"NewFeed",
	"PolicyRow",
	"PolicyVersionRow",
	"QueryListFilter",
	"QueryRow",
	"QueryStats",
	"QueryStatsFilter",
	"RetentionPrune",
	"RetentionState",
	"SampleRow",
	"SyncRecord",
	"WebhookDeliveryCursor",
	"WebhookDeliveryRow",
	"WebhookDelivered",
	"WebhookFailed",
	"WebhookPending",
	"WebhookSubscriptionCursor",
	"WebhookSubscriptionRow",
}

// storageDriverNames are the identifiers that would bind this package to one backend, present or
// future - a name here that does not exist yet is a refusal waiting for whoever writes it. They are
// refused even if somebody adds them to the list above.
var storageDriverNames = []string{
	"Open",
	"Store",
	"Migrate",
	"Migrations",
}

// storagePackageName reads the name the storage package declares, so the guard follows a rename
// instead of assuming what an unaliased import is called.
func storagePackageName(fset *token.FileSet, t *testing.T) string {
	t.Helper()
	entries, err := os.ReadDir("../storage")
	if err != nil {
		t.Fatalf("read the storage package directory: %v", err)
	}
	name := ""
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		file, err := parser.ParseFile(fset, "../storage/"+entry.Name(), nil, parser.PackageClauseOnly)
		if err != nil {
			t.Fatalf("parse ../storage/%s: %v", entry.Name(), err)
		}
		if file.Name == nil || file.Name.Name == "" {
			continue
		}
		// An external test package declares the same name with a _test suffix; it is not how
		// callers refer to the package.
		declared := strings.TrimSuffix(file.Name.Name, "_test")
		if name == "" {
			name = declared
		} else if name != declared {
			t.Fatalf("the storage package declares two names: %q and %q", name, declared)
		}
	}
	if name == "" {
		t.Fatal("found no package clause in ../storage")
	}
	return name
}

func TestServiceLayerNamesNoStorageDriver(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package directory: %v", err)
	}
	allowed := map[string]bool{}
	for _, name := range storageNamesInServiceLayer {
		allowed[name] = true
	}
	drivers := map[string]bool{}
	for _, name := range storageDriverNames {
		drivers[name] = true
	}

	fset := token.NewFileSet()
	// Read the declared name once: it cannot change during a run, and doing it here gives one
	// read and one failure instead of one per source file.
	declaredName := storagePackageName(fset, t)
	seen := map[string]bool{}
	var offenders []string
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files++
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		// The package's local name is whatever this file's import block says it is. Resolving it
		// from the imports rather than assuming "storage" is what keeps an aliased import - the
		// rename an editor makes on a collision, one line, no other trace - from walking around
		// this rule while the file goes on binding a backend.
		local := map[string]bool{}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if path != storageImportPath {
				continue
			}
			if imp.Name != nil {
				local[imp.Name.Name] = true
			} else {
				// An unaliased import is referred to by the name the package declares, which is
				// normally but not necessarily the last element of the path. Read it from the
				// package itself: assuming the name here would leave the guard green over a
				// renamed package while the reader believed it was covered.
				local[declaredName] = true
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || !local[pkg.Name] {
				return true
			}
			seen[sel.Sel.Name] = true
			pos := fset.Position(sel.Pos())
			// Name the form the source actually wrote: an aliased import makes the reader's grep
			// land on a line that spells the qualifier differently.
			written := pkg.Name + "." + sel.Sel.Name
			if drivers[sel.Sel.Name] {
				offenders = append(offenders, pos.String()+": the driver name storage."+sel.Sel.Name+
					" would bind this package to one backend (written "+written+")")
			} else if !allowed[sel.Sel.Name] {
				offenders = append(offenders, pos.String()+": storage."+sel.Sel.Name+
					" is not on the seam list (written "+written+
					"); add it there if the service layer genuinely needs the value type")
			}
			return true
		})
	}
	if files == 0 {
		t.Fatal("found no non-test source in the package directory")
	}
	sort.Strings(offenders)
	for _, o := range offenders {
		t.Error(o)
	}

	// The list is a ratchet in both directions: an entry nothing uses is a stale permission.
	for _, name := range storageNamesInServiceLayer {
		if !seen[name] {
			t.Errorf("storage.%s is listed as allowed but the package never uses it; remove the entry", name)
		}
	}
}
