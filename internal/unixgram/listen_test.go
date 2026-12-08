package unixgram

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestBindFailureNamesTheRemedy is the operator-facing half of the permission story: the message
// an operator actually sees has to say what to do about it. `bind: permission denied` alone is
// true, fatal and useless — the directory is owned by another uid and the operator has no way to
// know from the text whether to chown it, recreate it, or stop running as this user.
func TestBindFailureNamesTheRemedy(t *testing.T) {
	err := BindFailure("/run/aegis/querylog.sock", &fs.PathError{
		Op: "bind", Path: "/run/aegis/querylog.sock", Err: syscall.EACCES,
	})
	msg := err.Error()
	for _, want := range []string{
		"permission denied", // the syscall result is still there: the fact is not replaced
		"/run/aegis",        // which directory is the problem
		"uid " + itoa(os.Geteuid()),
		"Recreate it", // the two remedies, in the words an operator acts on
		"chown it",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("bind failure message does not name %q: the operator is left to guess the "+
				"remedy from a permission error\n  got: %s", want, msg)
		}
	}
	if errors.Is(err, fs.ErrPermission) == false {
		t.Fatalf("bind failure no longer unwraps to fs.ErrPermission, so a caller that classifies "+
			"the failure cannot see it is a permission problem: %v", err)
	}
}

// TestBindFailureLeavesOtherErrorsAlone keeps the remedy text off failures it does not explain: a
// non-permission bind failure gets the plain one-line message, not a lecture about volume
// ownership.
func TestBindFailureLeavesOtherErrorsAlone(t *testing.T) {
	err := BindFailure("/run/aegis/querylog.sock", &fs.PathError{
		Op: "bind", Path: "/run/aegis/querylog.sock", Err: syscall.EADDRINUSE,
	})
	if msg := err.Error(); strings.Contains(msg, "chown") || strings.Contains(msg, "Recreate") {
		t.Fatalf("a non-permission bind failure carries the volume-ownership remedy, which does "+
			"not explain it: %s", msg)
	}
	if !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("the underlying error was lost: %v", err)
	}
}

// TestListenOnAnUnwritableDirectorySaysSo is the same property against the real syscall, so the
// classification is not just a claim about a constructed error. Skipped as root, where the
// filesystem will let the bind through.
func TestListenOnAnUnwritableDirectorySaysSo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can bind into an unwritable directory, so the syscall path is untestable here: " +
			"this test is the only proof that Listen classifies a real EACCES (the constructed-error " +
			"test beside it proves the message, not the call site). Run it as uid 1000: " +
			"go test ./internal/unixgram -run TestListenOnAnUnwritableDirectorySaysSo -v, " +
			"or the gate image as docker run --user 1000:1000")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	// A relative socket name, because a UNIX socket path is capped near 108 bytes and a test
	// directory under a deep scratch path would fail with EINVAL (a length error wearing the
	// same "bind" prefix) before it ever reached the permission check.
	t.Chdir(dir)

	_, err := Listen("verify.sock")
	if err == nil {
		t.Fatal("bind into a directory this process cannot write succeeded")
	}
	if !strings.Contains(err.Error(), "chown it") {
		t.Fatalf("a real EACCES produced a message without the remedy, so the classification does "+
			"not hold against the syscall: %v", err)
	}
}

// TestListenReplacesAStaleSocketAndRefusesAFile is the recovery path a crash leaves behind: a
// socket file with no process behind it must be replaced, and a regular file at the same path must
// be refused, because deleting it would be this process removing something that is not its own.
func TestListenReplacesAStaleSocketAndRefusesAFile(t *testing.T) {
	dir := t.TempDir()
	// A relative name: a UNIX socket path is capped at 107 bytes and this test's directory is a
	// deep scratch path, which would fail at bind with EINVAL before reaching the stale-socket path.
	t.Chdir(dir)
	path := "verify.sock"

	first, err := Listen(path)
	if err != nil {
		t.Fatalf("first bind: %v", err)
	}
	// Close the connection but leave the file in place: what a killed process leaves.
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	second, err := Listen(path)
	if err != nil {
		t.Fatalf("re-bind over a stale socket: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("close second: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove socket: %v", err)
	}

	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("Listen replaced a regular file it did not create")
	} else if !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("refusal does not say why: %v", err)
	}
}

// TestRequesterNameIsBoundedAndDistinct: the asking end binds this address, so its length must be
// known before anything is bound and two askers must not collide. Both properties are what let the
// config validate the address that will actually exist rather than only the configured path.
func TestRequesterNameIsBoundedAndDistinct(t *testing.T) {
	for _, path := range []string{"/run/aegis/verify.sock", "/" + strings.Repeat("d", 90) + "/v.sock"} {
		longest := RequesterNameLength(path)
		if longest > MaxPath {
			continue // a path with no room is the config's to reject; the bound is still the bound
		}
		for _, seq := range []uint64{1, 2, 9_999} {
			name := RequesterName(path, 9_999_999, seq)
			if len(name) > longest {
				t.Fatalf("RequesterName(%q, 9999999, %d) is %d bytes, above the %d it reports as the "+
					"longest", path, seq, len(name), longest)
			}
		}
	}
	a := RequesterName("/run/aegis/verify.sock", 100, 1)
	b := RequesterName("/run/aegis/verify.sock", 101, 1)
	c := RequesterName("/run/aegis/verify.sock", 100, 2)
	d := RequesterName("/run/aegis/other.sock", 100, 1)
	if a == b || a == c || a == d {
		t.Fatalf("requester addresses collide: %q %q %q %q", a, b, c, d)
	}
	// Beside the socket, not in it: a requester name must never be a name the resolver would bind
	// or a caller would mistake for the configured socket itself.
	if filepath.Dir(a) != filepath.Dir("/run/aegis/verify.sock") || filepath.Base(a) == "verify.sock" {
		t.Fatalf("requester address %q is not a distinct name beside the socket", a)
	}
}

// TestRequesterAddressBindsInAShortDirectory is the property the config rule exists for: the derived
// address is a name the kernel carries, proven by binding it rather than by arithmetic alone.
func TestRequesterAddressBindsInAShortDirectory(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "uq")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	name := RequesterName(filepath.Join(dir, "verify.sock"), os.Getpid(), 1)
	if len(name) > MaxPath {
		t.Fatalf("derived address %q is %d bytes, above %d", name, len(name), MaxPath)
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		t.Fatalf("the derived address does not bind: %v", err)
	}
	_ = conn.Close()
}

// itoa avoids pulling strconv into a test that only needs the uid as text.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// TestVerificationPathFitsIsTheAddressThatGetsBound is the rule config and aegisd both ask, held
// where it lives. It is one rule and not two because the loader and the daemon used to disagree:
// the loader measured the derived requester address and refused a path the asker could not bind,
// while aegisd measured only the raw path and admitted it, so the same deployment was refused by
// one entry point and failed at bind in the other. The two paths below are the same length and
// differ only in how much room the directory leaves — a rule that checked one number for both would
// have to fail one of them.
func TestVerificationPathFitsIsTheAddressThatGetsBound(t *testing.T) {
	// 103 bytes in a directory that leaves room: the socket fits and so does the address its
	// asker derives beside it, so this must be accepted.
	roomy := "/run/" + strings.Repeat("s", 55)
	fits := roomy + "/" + strings.Repeat("v", 103-len(roomy)-1)
	if len(fits) != 103 {
		t.Fatalf("fixture path is %d bytes, want 103", len(fits))
	}
	if n := RequesterNameLength(fits); n > MaxPath {
		t.Fatalf("fixture's derived address is already %d bytes; it is meant to fit", n)
	}
	if err := VerificationPathFits(fits); err != nil {
		t.Fatalf("a 103-byte path whose derived %d-byte address binds was refused: %v",
			RequesterNameLength(fits), err)
	}

	// The same 103 bytes in a directory with no room left: the path fits sockaddr_un and the
	// address the asker must bind does not.
	tight := "/run/" + strings.Repeat("d", 91)
	cramped := tight + "/v.sock"
	if len(cramped) != 103 {
		t.Fatalf("fixture path is %d bytes, want 103", len(cramped))
	}
	if n := RequesterNameLength(cramped); n <= MaxPath {
		t.Fatalf("fixture's derived address is %d bytes; it is meant not to fit", n)
	}
	err := VerificationPathFits(cramped)
	if err == nil {
		t.Fatalf("a 103-byte path in %d bytes of directory was accepted, and its %d-byte derived "+
			"address cannot bind", len(tight), RequesterNameLength(cramped))
	}
	if !strings.Contains(err.Error(), "requester") {
		t.Fatalf("refusal = %q, want it to name the requester's address rather than only the path", err)
	}

	// And the path that is too long on its own is refused before the derived address is asked
	// about, so the message an operator reads is about what they configured.
	tooLong := "/run/" + strings.Repeat("x", MaxPath)
	if err := PathFits(tooLong); err == nil || !strings.Contains(err.Error(), "107 bytes") {
		t.Fatalf("PathFits(%d bytes) = %v, want a refusal naming the 107-byte bound", len(tooLong), err)
	}
}
