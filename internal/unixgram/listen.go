package unixgram

// Binding an AF_UNIX SOCK_DGRAM socket is the same five steps for both directions of the two-process
// handoff — the query log (aegisd binds, the resolver sends) and the verification channel (the
// resolver binds, aegisd asks) — so it lives here once. The two transports differ in their
// semantics, not in how a socket comes into existence, and a second copy of the stale-socket and
// permission-remedy logic is a second copy that can be wrong.
//
// The directory is created if it is absent, a stale socket left by a previous process is removed,
// and a path that exists and is not a socket is refused rather than deleted: an operator's
// misconfiguration is not this process's file to remove.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
)

// MaxPath is the longest path sockaddr_un.sun_path carries: 108 bytes including the terminating
// NUL. A path of exactly this many bytes binds; one byte more fails in the kernel, which is why
// every check is against this number rather than against the 108 the struct declares.
const MaxPath = 107

// RequesterName is the local address the asking end binds beside the socket at path: in the
// socket's own directory, carrying a digest of its name, this process's pid and a per-process
// sequence. It is derived rather than appended because a name built by concatenation grows with
// the socket's own path, so a socket path that validates can still leave no room for the address
// its caller has to bind - and that failure surfaces at bind time, in whichever process asks
// first, as a bare EINVAL.
func RequesterName(path string, pid int, seq uint64) string {
	sum := sha256.Sum256([]byte(path))
	return filepath.Join(filepath.Dir(path), fmt.Sprintf(".rq-%x-%07d-%04d", sum[:6], pid, seq))
}

// RequesterNameLength is the longest address RequesterName builds for path: the top of Linux's
// default pid_max and a four-digit sequence. A caller validating a configured path checks this
// beside the path's own length, so "valid" means "the address that will actually be bound".
func RequesterNameLength(path string) int {
	return len(RequesterName(path, 9_999_999, 9_999))
}

// PathFits reports why path cannot be bound as an AF_UNIX datagram socket. nil means the kernel
// will accept it, and the message names both lengths because the operator's next question is "how
// much longer is it".
func PathFits(path string) error {
	if n := len(path); n > MaxPath {
		return fmt.Errorf("a path of %d bytes is above the %d bytes sockaddr_un carries", n, MaxPath)
	}
	return nil
}

// RequesterFits reports why the address the asking end derives beside path cannot be bound. It is a
// separate question from PathFits because a socket path that fits can still leave no room for the
// name its asker has to bind, and the kernel reports that as a bare EINVAL in the other process.
func RequesterFits(path string) error {
	if n := RequesterNameLength(path); n > MaxPath {
		return fmt.Errorf("the address its requester binds beside it in %s is at most %d bytes, "+
			"above the %d bytes sockaddr_un carries", filepath.Dir(path), n, MaxPath)
	}
	return nil
}

// VerificationPathFits is the whole rule for a verification socket path, in the one place that
// decides how long such a path may be: the socket itself is bound by the resolver and the derived
// address is bound by whoever asks it, so both have to fit. The config loader and aegisd both call
// this, because a second copy of the rule is a second rule — the loader once refused a path whose
// derived address did not fit while aegisd accepted the same path and failed at bind.
func VerificationPathFits(path string) error {
	if err := PathFits(path); err != nil {
		return err
	}
	return RequesterFits(path)
}

// Listen binds path and returns the datagram socket. A bind failure is returned to the caller,
// which decides whether it is fatal: for the query log it is (a management plane that cannot
// receive the log has no log), and for the verification channel it is too (a resolver asked to
// answer probes and unable to bind would answer none of them, silently).
func Listen(path string) (*net.UnixConn, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("unixgram: create %s: %w", dir, err)
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("unixgram: %s exists and is not a socket; refusing to remove it", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("unixgram: remove stale socket %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("unixgram: inspect %s: %w", path, err)
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return nil, BindFailure(path, err)
	}
	return conn, nil
}

// BindFailure is the message an operator actually reads when the socket cannot be created. The
// bare `bind: permission denied` names the syscall and nothing else, and the cause is almost
// never this process's fault: a run directory left behind by a deployment that ran as a
// different uid (a pre-existing `aegis-run` volume, in the shipped compose stack) is owned by
// that uid, and no amount of restarting changes its owner. So the permission case says which
// directory, which uid this process is, and the two things that fix it — recreate the volume, or
// chown it — because an error that only describes the symptom leaves the operator guessing at
// the remedy.
func BindFailure(path string, err error) error {
	if !errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("unixgram: bind %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	return fmt.Errorf("unixgram: bind %s: %w: this process runs as uid %d and cannot create a "+
		"socket in %s, which is owned by another user. That is what a run directory inherited from "+
		"an earlier deployment looks like. Recreate it (for the compose stack: `docker compose down -v` "+
		"removes the aegis-run volume, and the next start recreates it owned by the image's uid) or "+
		"chown it to uid %d", path, err, os.Geteuid(), dir, os.Geteuid())
}
