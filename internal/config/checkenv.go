package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
)

// CheckEnvironment does everything Validate must not (D17(a)): it takes the config
// and answers whether this host can satisfy it — the snapshot directory exists, is a
// directory, and is readable. It runs once at start-up, after Load, and never on the
// SIGHUP reload path, so a reload cannot fail because a filesystem hiccuped.
//
// The classes are distinct by construction (D20(c)): a directory with mode 000 is
// "unreadable" because stat succeeds and the fault surfaces at open, while "permission
// denied" is reserved for a blocked PARENT, where stat itself fails with EACCES.
func (c *Config) CheckEnvironment() error {
	dir := c.Snapshot.Dir
	info, err := os.Stat(dir)
	if err != nil {
		// Separate absence from a permission problem: "does not exist" on an EACCES
		// sends an operator hunting the wrong fault.
		if errors.Is(err, fs.ErrNotExist) {
			return newErr("snapshot.dir", strconv.Quote(dir), "does not exist", err)
		}
		if errors.Is(err, fs.ErrPermission) {
			// D19(b): a permission fault on the path or its parent is not a missing
			// directory, and describing it as one sends an operator to create something
			// that already exists.
			return newErr("snapshot.dir", strconv.Quote(dir), "permission denied", err)
		}
		return newErr("snapshot.dir", strconv.Quote(dir), "cannot be examined: "+err.Error(), err)
	}
	if !info.IsDir() {
		return newErr("snapshot.dir", strconv.Quote(dir), "is not a directory")
	}
	// os.Stat succeeds on a directory this process cannot list, so readability is
	// proven by opening and reading the first name.
	f, err := os.Open(dir)
	if err != nil {
		return newErr("snapshot.dir", strconv.Quote(dir), "is unreadable by this process")
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Readdirnames(1); err != nil && err != io.EOF {
		return newErr("snapshot.dir", strconv.Quote(dir), "is unreadable by this process")
	}
	return nil
}

// String renders the config's identity for a log line.
func (c *Config) String() string {
	return fmt.Sprintf("config{snapshot:%s listeners:%d upstreams:%d}",
		c.Snapshot.Dir, len(c.Listeners), len(c.Upstreams))
}
