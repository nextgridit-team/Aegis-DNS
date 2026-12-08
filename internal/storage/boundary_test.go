package storage

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestDataPlaneDoesNotLinkStorage is D53's boundary as a test rather than a convention.
//
// The shipped binary is the data plane. It reads a published snapshot file, so it must not
// link storage — not directly and not transitively through a snapshot publisher. `go list
// -deps` answers exactly that question, and it keeps answering it after everyone stops
// reading the imports by hand.
func TestDataPlaneDoesNotLinkStorage(t *testing.T) {
	root := moduleRoot(t)
	out, err := runGoList(t, root, "./cmd/aegis-dns")
	if err != nil {
		t.Fatalf("go list -deps ./cmd/aegis-dns: %v\n%s", err, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if linksStorage(line) {
			// Print the line that matched, not the constant: a transitive link months from now
			// arrives as internal/storage/ingest or deeper, and the path is the finding.
			t.Fatalf("the shipped binary links %s: the answer path must read a snapshot file, "+
				"not storage (D53)", strings.TrimSpace(line))
		}
	}
	// Sanity: the command really listed the binary's dependencies, so an empty answer cannot
	// pass for a passing answer.
	if !strings.Contains(out, "github.com/nextgridit-team/aegis-dns/cmd/aegis-dns") {
		t.Fatalf("go list -deps printed no dependency on the binary itself:\n%s", out)
	}
}

// TestPolicyPackageDoesNotLinkStorage is the same check for the package that compiles
// generations: policy owns snapshots, storage owns feed state, and neither reaches into the
// other.
func TestPolicyPackageDoesNotLinkStorage(t *testing.T) {
	root := moduleRoot(t)
	// The data plane and the compiler's dependencies must not reach storage, and the packages
	// that own policy and resolution must not reach ingest either: ingest links storage, so a
	// link from here would carry it into the shipped binary by the back door (D53, review 059).
	const ingestPkg = "github.com/nextgridit-team/aegis-dns/internal/ingest"
	for _, pkg := range []string{"./internal/policy", "./internal/dns", "./internal/intelligence"} {
		out, err := runGoList(t, root, pkg)
		if err != nil {
			t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
		}
		for _, line := range strings.Split(out, "\n") {
			dep := strings.TrimSpace(line)
			if linksStorage(line) {
				t.Fatalf("%s links %s: the boundary is one-way", pkg, dep)
			}
			if dep == ingestPkg || strings.HasPrefix(dep, ingestPkg+"/") {
				t.Fatalf("%s links %s, which links storage: the answer path would inherit the database", pkg, dep)
			}
		}
	}
}

// storagePkg is the path every dependency comparison below is made against.
const storagePkg = "github.com/nextgridit-team/aegis-dns/internal/storage"

// linksStorage reports whether a dependency path IS internal/storage or lives under it
// (D53(a)). A prefix match, not a suffix one: internal/storage/sub is still storage, and a
// suffix test lets a subpackage walk past the guard on the artefact that ships. Both
// boundary tests call this, so there is one strength here and not two.
func linksStorage(line string) bool {
	p := strings.TrimSpace(line)
	return p == storagePkg || strings.HasPrefix(p, storagePkg+"/")
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	// <root>/internal/storage/boundary_test.go
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func runGoList(t *testing.T, root, pkg string) (string, error) {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", pkg)
	cmd.Dir = root
	out, err := cmd.Output()
	return string(out), err
}
