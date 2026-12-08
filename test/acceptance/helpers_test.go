package acceptance

// Helpers shared across this package's test files, kept in a file whose name says so: a helper that
// lives inside `listener_address_test.go` and is called from a probe test is a helper the next
// reader finds by grep, not by knowing where to look.

import (
	"os"
	"path/filepath"
	"testing"
)

// socketDirFor creates the directory that will hold sockName, and refuses to hand back one whose
// socket path the kernel would not accept. The 107-byte sockaddr_un limit is a property of the
// whole path, including whatever base TMPDIR names, so a developer with a deep TMPDIR
// would otherwise get a twenty-second timeout while aegisd said, in its log, that it refused the
// path - the gate could never see it, because /go/cache/tmp is short. The base is therefore chosen
// to fit rather than inherited, and the fallbacks are tried in order only when it does not.
func socketDirFor(t *testing.T, prefix, sockName string, fits func(string) error) string {
	t.Helper()
	var lastErr error
	for _, base := range []string{"", "/tmp", "/var/tmp"} {
		dir, err := os.MkdirTemp(base, prefix)
		if err != nil {
			lastErr = err
			continue
		}
		if err := fits(filepath.Join(dir, sockName)); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return dir
		} else {
			lastErr = err
		}
		_ = os.RemoveAll(dir)
	}
	t.Fatalf("no temporary directory yields a socket path the kernel accepts for %s: %v", sockName, lastErr)
	return ""
}
