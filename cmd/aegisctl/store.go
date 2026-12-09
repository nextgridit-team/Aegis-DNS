package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// The store verbs are the offline half of the CLI: they open the state file directly instead
// of calling a daemon, which is the only way to work when there is no daemon to call — the
// daemon is stopped, and no admin credential exists to call it with. They run inside the
// management image, because the images carry no shell and no SQLite binary and this binary is
// what ships beside the database.
//
//	aegisctl store check --db PATH              integrity and row counts of that file
//	aegisctl store backup --db PATH --to FILE   one consistent copy, made by SQLite
//	aegisctl store restore --db PATH --from FILE  put a copy back, after checking it
//	aegisctl store purge-credentials --db PATH  empty the credential table, then checkpoint
//
// Nothing here starts a process or speaks HTTP, so it also accepts no --token: a credential is
// exactly what the operator does not have when they reach for this.
func cmdStore(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(errOut, "aegisctl: store requires check|backup|restore|purge-credentials")
		return exitUsage
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "check":
		fs := newFS("store check", errOut)
		dbPath := fs.String("db", "", "path to the state file (required)")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		s, code := openStoreReadOnly(ctx, "check", *dbPath, out, errOut)
		if s == nil {
			return code
		}
		defer func() { _ = s.Close() }()
		facts, err := s.Integrity(ctx)
		if err != nil {
			return storeFail(out, errOut, err)
		}
		emitted := storeEmit(out, errOut, struct {
			DB string `json:"db"`
			storage.Integrity
		}{DB: *dbPath, Integrity: facts})
		// The verdict is the answer, and it has to be in the exit status too: a script that
		// writes `aegisctl store check && aegisctl store restore` must stop here, not at the
		// restore. The report is emitted either way so the operator can read what was wrong.
		if facts.Verdict != "ok" {
			_, _ = fmt.Fprintf(errOut, "aegisctl: store check: %s is not a usable store: %s\n", *dbPath, facts.Verdict)
			return exitFailed
		}
		return emitted
	case "backup":
		fs := newFS("store backup", errOut)
		dbPath := fs.String("db", "", "path to the state file (required)")
		to := fs.String("to", "", "path to write the copy to (required; must not exist)")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		s, code := openStore(ctx, "backup", *dbPath, out, errOut)
		if s == nil {
			return code
		}
		defer func() { _ = s.Close() }()
		if *to == "" {
			_, _ = fmt.Fprintln(errOut, "aegisctl: store backup: --to is required")
			return exitUsage
		}
		size, err := s.BackupTo(ctx, *to)
		if err != nil {
			return storeFail(out, errOut, err)
		}
		return storeEmit(out, errOut, struct {
			DB     string `json:"db"`
			Backup string `json:"backup"`
			Bytes  int64  `json:"bytes"`
		}{DB: *dbPath, Backup: *to, Bytes: size})
	case "restore":
		fs := newFS("store restore", errOut)
		dbPath := fs.String("db", "", "path to the state file to replace (required)")
		from := fs.String("from", "", "path of the copy to restore from (required)")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		if *dbPath == "" || *from == "" {
			_, _ = fmt.Fprintln(errOut, "aegisctl: store restore: --db and --from are both required")
			return exitUsage
		}
		facts, err := storage.RestoreFrom(ctx, *from, *dbPath)
		if err != nil {
			return storeFail(out, errOut, err)
		}
		return storeEmit(out, errOut, struct {
			DB string `json:"db"`
			storage.Integrity
		}{DB: *dbPath, Integrity: facts})
	case "purge-credentials":
		fs := newFS("store purge-credentials", errOut)
		dbPath := fs.String("db", "", "path to the state file (required)")
		if err := fs.Parse(rest); err != nil {
			return exitUsage
		}
		s, code := openStore(ctx, "purge-credentials", *dbPath, out, errOut)
		if s == nil {
			return code
		}
		defer func() { _ = s.Close() }()
		deleted, err := s.PurgeTokens(ctx)
		if err != nil {
			// A delete that committed but whose log could not be folded is a partial
			// outcome, not a plain failure: say what was deleted so an operator does not
			// run the purge again against rows that are already gone, and say the log
			// still holds the deletion.
			var notFolded *storage.PurgeLogNotFolded
			if errors.As(err, &notFolded) {
				_ = json.NewEncoder(out).Encode(map[string]any{
					"ok": false, "code": "store_failed", "detail": err.Error(),
					"deleted": notFolded.Deleted, "log_folded": false,
				})
				_, _ = fmt.Fprintf(errOut, "aegisctl: %v\n", err)
				return exitFailed
			}
			return storeFail(out, errOut, err)
		}
		// The count comes from the integrity read rather than the repository's CountTokens:
		// that call is gated on Migrate having run in this process, and this process does not
		// migrate — it reports on a file the daemon already brought to head.
		facts, err := s.Integrity(ctx)
		if err != nil {
			return storeFail(out, errOut, err)
		}
		return storeEmit(out, errOut, struct {
			DB        string `json:"db"`
			Deleted   int    `json:"deleted"`
			Remaining int64  `json:"remaining"`
		}{DB: *dbPath, Deleted: deleted, Remaining: facts.Tokens})
	default:
		_, _ = fmt.Fprintf(errOut, "aegisctl: unknown store verb %q (check|backup|restore|purge-credentials)\n", verb)
		return exitUsage
	}
}

// openStore opens the named state file, or reports why it will not. A missing path is a usage
// error rather than an empty database: opening it would create a schema-less file at the
// operator's typo, and the next daemon start would migrate it into a plausible-looking empty
// store — the opposite of a recovery.
func openStore(ctx context.Context, verb, path string, out, errOut io.Writer) (*storage.Store, int) {
	return openStoreWith(ctx, verb, path, out, errOut,
		func(ctx context.Context, path string) (*storage.Store, error) { return storage.Open(ctx, path) })
}

// openStoreReadOnly is the check path. It must not create a sidecar or change a byte of the
// file it reports on, so it opens the same way `storage.OpenReadOnly` does rather than through
// the writable handle the other verbs use.
func openStoreReadOnly(ctx context.Context, verb, path string, out, errOut io.Writer) (*storage.Store, int) {
	return openStoreWith(ctx, verb, path, out, errOut, storage.OpenReadOnly)
}

func openStoreWith(ctx context.Context, verb, path string, out, errOut io.Writer,
	open func(context.Context, string) (*storage.Store, error)) (*storage.Store, int) {
	if path == "" {
		_, _ = fmt.Fprintf(errOut, "aegisctl: store %s: --db is required\n", verb)
		return nil, exitUsage
	}
	if _, err := os.Stat(path); err != nil {
		return nil, storeFail(out, errOut, fmt.Errorf("store %s: %w", verb, err))
	}
	s, err := open(ctx, path)
	if err != nil {
		return nil, storeFail(out, errOut, err)
	}
	return s, exitOK
}

// storeEmit prints one JSON object on stdout, matching every other verb's contract.
func storeEmit(out, errOut io.Writer, v any) int {
	if err := json.NewEncoder(out).Encode(v); err != nil {
		_, _ = fmt.Fprintf(errOut, "aegisctl: %v\n", err)
		return exitFailed
	}
	return exitOK
}

// storeFail prints the failure as the same machine-readable object shape on stdout and a human
// line on stderr, so an agent branches on stdout and an operator reads stderr.
func storeFail(out, errOut io.Writer, err error) int {
	_ = json.NewEncoder(out).Encode(map[string]any{"ok": false, "code": "store_failed", "detail": err.Error()})
	_, _ = fmt.Fprintf(errOut, "aegisctl: %v\n", err)
	return exitFailed
}
