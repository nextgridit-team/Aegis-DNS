package web

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storageImportPrefix is the package tree the dashboard may not import. It is a prefix rather
// than an exact path so a subpackage of the storage package is refused too: the seam is between
// the product and the database, not between the product and one directory.
const storageImportPrefix = "github.com/nextgridit-team/aegis-dns/internal/storage"

// TestTheDashboardImportsNoStoragePackage holds the rule the package comment states.
//
// The rule exists because the second backend must be a driver package and a migration tree, not
// a change to every view. A page that reached past the service layer would have to be rewritten
// — or worse, would work against one backend and silently misreport the other — and a review
// that relied on noticing the import is a review that will one day not notice it.
//
// The scan covers this directory's test files as well as its source: a test that opened a
// database would tie the package's tests to a backend exactly as an import in web.go would.
//
// What it holds is the direct edge from this package, and nothing wider: the service layer this
// page calls imports the storage package itself, so the driver is in the binary either way. The
// rule is about where a view may reach, not about what the process links.
func TestTheDashboardImportsNoStoragePackage(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read the package directory: %v", err)
	}
	fset := token.NewFileSet()
	var scanned int
	var offenders []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		scanned++
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(path, storageImportPrefix) {
				offenders = append(offenders, filepath.Base(name)+": imports "+path)
			}
		}
	}
	if scanned == 0 {
		t.Fatal("found no Go source in the package directory, so this test would pass over nothing")
	}
	if len(offenders) > 0 {
		t.Fatalf("the dashboard must read through the service layer, not the storage package: %s",
			strings.Join(offenders, "; "))
	}
}
