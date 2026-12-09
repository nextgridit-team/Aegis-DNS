// Restore into a clean instance, driven the way an operator does it: the real binaries, a real
// backup taken while the management plane runs, `aegisctl store restore` into a directory that
// holds nothing else, and a second resolver answering from the carried generation.
package acceptance

// The claim this file guards is the one a backup exists for: a copy taken from a running
// deployment, put back into an empty one, serves the same answers, keeps its audit chain
// verifiable at the same head, accepts the credentials issued before the copy, and prunes again.
// Every assertion below is made against state the test wrote a moment earlier — nothing is
// asserted from a fixture that could have been true regardless of the restore.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// stopProcess asks a child to shut down and waits for it to exit, returning its exit state.
// SIGTERM rather than Kill: aegisd folds its write-ahead log on the way out, and a store whose
// last writes are still in the log is exactly the state a backup taken by `cp` would lose.
func stopProcess(t *testing.T, p *process) error {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatalf("%s did not exit after SIGTERM", p.name)
		return nil
	}
}

// seedInstance is the state a deployment has before the operator takes a copy: a permanent
// block policy (approved by a second admin), a temporary one with an incident id, and a
// read-scope credential issued to somebody else.
func seedInstance(t *testing.T, base, admin string) (readToken string) {
	t.Helper()
	create := call(t, "POST", base+"/api/v1/policies", admin, map[string]any{
		"name": "restore-permanent-block", "mode": "enforce", "priority": 10,
		"rules": []map[string]any{{"pattern": "blocked.synthetic.test", "match": "subdomains", "action": "nxdomain"}},
	})
	if create.status != 201 {
		t.Fatalf("create permanent policy: %d %s", create.status, create.body)
	}
	policyID, _ := create.json(t)["id"].(string)
	approver := issueToken(t, base, admin, "restore-approver", []string{"read", "admin"})
	list := call(t, "GET", base+"/api/v1/approvals?state=pending", admin, nil)
	if list.status != 200 {
		t.Fatalf("list approvals: %d %s", list.status, list.body)
	}
	approvalID := ""
	if approvals, ok := list.json(t)["approvals"].([]any); ok {
		for _, raw := range approvals {
			a, _ := raw.(map[string]any)
			if a["object_id"] == policyID {
				approvalID, _ = a["id"].(string)
			}
		}
	}
	if approvalID == "" {
		t.Fatalf("no pending approval for policy %s: %s", policyID, list.body)
	}
	decide := call(t, "POST", base+"/api/v1/approvals/"+approvalID+"/decide", approver,
		map[string]any{"approve": true})
	if decide.status != 200 {
		t.Fatalf("approve policy: %d %s", decide.status, decide.body)
	}
	temp := call(t, "POST", base+"/api/v1/policies", admin, map[string]any{
		"name": "restore-temporary-block", "mode": "enforce", "priority": 5, "ttl": "30m",
		"incident_id": "INC-RESTORE-1", "reason": "restore acceptance",
		"rules": []map[string]any{{"pattern": "phish.synthetic.test", "match": "subdomains", "action": "nxdomain"}},
	})
	if temp.status != 201 {
		t.Fatalf("create temporary policy: %d %s", temp.status, temp.body)
	}
	publish := call(t, "POST", base+"/api/v1/publish", admin, nil)
	if publish.status != 200 {
		t.Fatalf("publish: %d %s", publish.status, publish.body)
	}
	return issueToken(t, base, admin, "restore-reader", []string{"read"})
}

// copyGenerationFiles carries the published generation to the clean instance. It is deliberately
// a separate function: the files are not in the store, and a restore that forgets them is the
// failure this test's answer assertions would catch.
func copyGenerationFiles(t *testing.T, from, to string) {
	t.Helper()
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatalf("read snapshot dir %s: %v", from, err)
	}
	copied := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), data, 0o644); err != nil {
			t.Fatalf("write %s: %v", e.Name(), err)
		}
		copied++
	}
	if copied == 0 {
		t.Fatalf("the source snapshot directory %s holds no generation files", from)
	}
}

// TestRestoreIntoACleanInstanceServesTheSameAnswers measures the first of those two facts.
func TestRestoreIntoACleanInstanceServesTheSameAnswers(t *testing.T) {
	if testing.Short() {
		t.Skip("acceptance proof starts processes; skipped in -short")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	aegisDNS := buildBinary(t, binDir, "aegis-dns")
	aegisD := buildBinary(t, binDir, "aegisd")
	aegisctl := buildBinary(t, binDir, "aegisctl")
	stub := buildBinary(t, binDir, "stub-upstream", "proof")

	const pepper = "restore-acceptance-pepper"
	upstream := start(t, "stub-upstream", stub, "-addr", childListenAddr)
	upAddr := waitReportedAddr(t, upstream, "the fixture upstream", stubServing, 1, 10*time.Second)[0]
	waitFor(t, "the fixture upstream to answer", 10*time.Second, func() bool {
		rcode, _, err := query(upAddr, controlName, "udp")
		return err == nil && rcode == mdns.RcodeSuccess
	})

	// ---- the source instance ------------------------------------------------------------
	srcDir := filepath.Join(dir, "source")
	srcSnap := filepath.Join(srcDir, "snap")
	if err := os.MkdirAll(srcSnap, 0o755); err != nil {
		t.Fatalf("mkdir source: %v", err)
	}
	srcDB := filepath.Join(srcDir, "aegis.db")
	src := start(t, "aegisd-source", aegisD,
		"-addr", childListenAddr, "-db", srcDB, "-snapshot-dir", srcSnap,
		"-token-pepper", pepper, "-resolver-config", "", "-query-log-socket", "",
		"-log-level", "info")
	srcBase := "http://" + waitReportedAddr(t, src, "the source daemon", mgmtServing, 1, 20*time.Second)[0]
	waitFor(t, "the source daemon's health endpoint", 20*time.Second, func() bool {
		return reachable(srcBase + "/healthz")
	})
	boot := call(t, "POST", srcBase+"/api/v1/auth/tokens", "", map[string]any{
		"agent_id": "restore-source", "scopes": []string{"read", "respond", "admin"},
	})
	if boot.status != 201 {
		t.Fatalf("bootstrap: %d %s", boot.status, boot.body)
	}
	admin, _ := boot.json(t)["secret"].(string)
	readToken := seedInstance(t, srcBase, admin)

	policiesBefore := call(t, "GET", srcBase+"/api/v1/policies?limit=100", admin, nil)
	generationBefore := call(t, "GET", srcBase+"/api/v1/publish", admin, nil)
	verifyBefore := call(t, "GET", srcBase+"/api/v1/audit/verify", admin, nil)
	if policiesBefore.status != 200 || generationBefore.status != 200 || verifyBefore.status != 200 {
		t.Fatalf("record source state: policies %d, generation %d, verify %d",
			policiesBefore.status, generationBefore.status, verifyBefore.status)
	}

	// ---- the backup, taken while the management plane runs ------------------------------
	backup := filepath.Join(dir, "aegis-backup.db")
	out, err := exec.Command(aegisctl, "store", "backup", "--db", srcDB, "--to", backup).CombinedOutput()
	if err != nil {
		t.Fatalf("aegisctl store backup: %v\n%s", err, out)
	}
	fi, err := os.Stat(backup)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("backup mode = %o, want 600: the copy carries the credential table", mode)
	}
	if err := stopProcess(t, src); err != nil {
		t.Logf("source daemon exit state: %v", err)
	}

	if out, err := exec.Command(aegisctl, "store", "check", "--db", backup).CombinedOutput(); err != nil {
		t.Fatalf("aegisctl store check on the backup: %v\n%s", err, out)
	} else {
		var checked struct {
			Integrity string `json:"integrity"`
			Tokens    int64  `json:"tokens"`
			Policies  int64  `json:"policies"`
			Audit     int64  `json:"audit"`
		}
		if err := json.Unmarshal(out, &checked); err != nil {
			t.Fatalf("decode store check: %v (%s)", err, out)
		}
		if checked.Integrity != "ok" || checked.Tokens != 3 || checked.Policies != 2 || checked.Audit == 0 {
			t.Fatalf("store check on the backup = %+v, want integrity ok and the three credentials, two policies and a non-empty audit log", checked)
		}
	}

	// ---- the clean instance: a different directory, nothing but the restore -------------
	cleanDir := filepath.Join(dir, "clean")
	cleanSnap := filepath.Join(cleanDir, "snap")
	if err := os.MkdirAll(cleanSnap, 0o700); err != nil {
		t.Fatalf("mkdir clean: %v", err)
	}
	cleanDB := filepath.Join(cleanDir, "aegis.db")
	if out, err := exec.Command(aegisctl, "store", "restore", "--db", cleanDB, "--from", backup).CombinedOutput(); err != nil {
		t.Fatalf("aegisctl store restore into the clean directory: %v\n%s", err, out)
	}
	fi, err = os.Stat(cleanDB)
	if err != nil {
		t.Fatalf("stat the restored store: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("restored store mode = %v, want 600", fi.Mode().Perm())
	}
	copyGenerationFiles(t, srcSnap, cleanSnap)

	// The source instance is not touched from here on: its directory is left as it was, and the
	// rest of the test talks only to the clean instance.
	clean := start(t, "aegisd-clean", aegisD,
		"-addr", childListenAddr, "-db", cleanDB, "-snapshot-dir", cleanSnap,
		"-token-pepper", pepper, "-resolver-config", "", "-query-log-socket", "",
		// a window short enough to observe a pass in this test, on an instance restored
		// from a backup whose audit log has no window at all
		"-retention-query-window", "10s", "-retention-audit-window", "10s",
		"-retention-interval", "3s", "-retention-batch", "1000",
		"-log-level", "info")
	cleanBase := "http://" + waitReportedAddr(t, clean, "the clean daemon", mgmtServing, 1, 20*time.Second)[0]
	waitFor(t, "the clean daemon's health endpoint", 20*time.Second, func() bool {
		return reachable(cleanBase + "/healthz")
	})

	// 1. The credential issued on the source instance still authenticates here.
	if got := call(t, "GET", cleanBase+"/api/v1/policies", readToken, nil); got.status != 200 {
		t.Fatalf("the source-issued read credential was refused by the clean instance: %d %s", got.status, got.body)
	}
	if got := call(t, "GET", cleanBase+"/api/v1/policies", "", nil); got.status != 401 {
		t.Fatalf("an unauthenticated read = %d, want 401: the restored instance must not be open", got.status)
	}

	// 2. The chain verifies over the same entries, to the same head.
	verifyAfter := call(t, "GET", cleanBase+"/api/v1/audit/verify", admin, nil)
	if verifyAfter.status != 200 {
		t.Fatalf("audit verify on the clean instance: %d %s", verifyAfter.status, verifyAfter.body)
	}
	beforeJSON, afterJSON := verifyBefore.json(t), verifyAfter.json(t)
	if intact, _ := afterJSON["intact"].(bool); !intact {
		t.Fatalf("the restored chain did not verify: %s", verifyAfter.body)
	}
	if beforeJSON["to"] != afterJSON["to"] || beforeJSON["from"] != afterJSON["from"] {
		t.Fatalf("the restored chain's head moved: %v..%v became %v..%v",
			beforeJSON["from"], beforeJSON["to"], afterJSON["from"], afterJSON["to"])
	}

	// 3. The policy list and the published generation are the ones recorded.
	policiesAfter := call(t, "GET", cleanBase+"/api/v1/policies?limit=100", admin, nil)
	if string(policiesAfter.body) != string(policiesBefore.body) {
		t.Fatalf("policy list changed across the restore:\nbefore %s\nafter  %s", policiesBefore.body, policiesAfter.body)
	}
	generationAfter := call(t, "GET", cleanBase+"/api/v1/publish", admin, nil)
	genFact := func(raw response) map[string]any {
		v := raw.json(t)
		out := map[string]any{}
		for _, k := range []string{"generation", "rules", "content_hash", "written_at", "compiler"} {
			out[k] = v[k]
		}
		return out
	}
	beforeFacts, afterFacts := genFact(generationBefore), genFact(generationAfter)
	for k, want := range beforeFacts {
		if afterFacts[k] != want {
			t.Fatalf("generation.%s = %v after the restore, want %v", k, afterFacts[k], want)
		}
	}

	// 4. The restored instance answers: NXDOMAIN for what was blocked, the fixture's address
	//    for a name that was not.
	cfg := map[string]any{
		"snapshot": map[string]any{"dir": cleanSnap, "poll_interval": "100ms"},
		"listeners": []map[string]any{
			{"name": "udp", "address": childListenAddr, "protocol": "udp", "udp_size": 1232,
				"read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64},
			{"name": "tcp", "address": childListenAddr, "protocol": "tcp", "udp_size": 1232,
				"read_timeout": "2s", "write_timeout": "2s", "max_tcp_queries": 64},
		},
		"upstreams": []map[string]any{{"name": "fixture", "address": upAddr, "transport": "udp",
			"pool_size": 2, "timeout": "1s", "weight": 1, "enabled": true}},
		"routes": []map[string]any{{"id": "default", "upstreams": []string{"fixture"}}},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal resolver config: %v", err)
	}
	cfgPath := filepath.Join(cleanDir, "resolver.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write resolver config: %v", err)
	}
	resolver := start(t, "aegis-dns-clean", aegisDNS, "-config", cfgPath)
	bound := waitReportedAddr(t, resolver, "the restored instance's resolver", servingListeners, 2, 25*time.Second)
	dnsAddr := map[string]string{"udp": bound[0], "tcp": bound[1]}
	waitFor(t, "the restored policy to answer NXDOMAIN", 25*time.Second, func() bool {
		rcode, _ := polledState(dnsAddr["udp"], blockedName)
		return rcode == mdns.RcodeNameError
	})
	for _, network := range []string{"udp", "tcp"} {
		if rcode, addrs := answer(t, dnsAddr[network], blockedName, network); rcode != mdns.RcodeNameError || len(addrs) != 0 {
			t.Fatalf("%s %s = %s %v, want NXDOMAIN with no answers", network, blockedName,
				mdns.RcodeToString[rcode], addrs)
		}
		if rcode, _ := answer(t, dnsAddr[network], "phish.synthetic.test.", network); rcode != mdns.RcodeNameError {
			t.Fatalf("%s phish.synthetic.test = %s, want NXDOMAIN (the temporary policy must be carried too)",
				network, mdns.RcodeToString[rcode])
		}
		rcode, addrs := answer(t, dnsAddr[network], controlName, network)
		if rcode != mdns.RcodeSuccess || len(addrs) != 1 || addrs[0] != controlAddr {
			t.Fatalf("%s %s = %s %v, want NOERROR [%s] from the fixture upstream",
				network, controlName, mdns.RcodeToString[rcode], addrs, controlAddr)
		}
	}

	// 5. Retention resumes on the new instance: a pass prunes the restored entries and writes
	//    an anchor, and the chain still verifies from that anchor.
	waitFor(t, "a retention pass to prune the restored audit log", 20*time.Second, func() bool {
		st := call(t, "GET", cleanBase+"/api/v1/status", admin, nil)
		if st.status != 200 {
			return false
		}
		ret, _ := st.json(t)["retention"].(map[string]any)
		if ret == nil {
			return false
		}
		anchors, _ := ret["audit_anchors"].(float64)
		return anchors >= 1
	})
	status := call(t, "GET", cleanBase+"/api/v1/status", admin, nil).json(t)
	ret, _ := status["retention"].(map[string]any)
	if ret == nil {
		t.Fatalf("the restored instance reports no retention section: %s", status)
	}
	passes, _ := ret["last_prune"].([]any)
	found := false
	for _, raw := range passes {
		p, _ := raw.(map[string]any)
		if p["target"] == "audit_log" && p["outcome"] == "pruned" {
			if n, _ := p["rows_deleted"].(float64); n <= 0 {
				t.Fatalf("the restored instance's audit pass removed %v rows", p["rows_deleted"])
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit prune was recorded on the restored instance: %v", ret["last_prune"])
	}
	prunedVerify := call(t, "GET", cleanBase+"/api/v1/audit/verify", admin, nil).json(t)
	if intact, _ := prunedVerify["intact"].(bool); !intact {
		t.Fatalf("the chain did not verify after a prune on the restored instance: %s", prunedVerify)
	}
	start2, _ := prunedVerify["start"].(map[string]any)
	if kind, _ := start2["kind"].(string); kind != "anchor" {
		t.Fatalf("verify after the prune reports start.kind = %v, want anchor: %v", start2["kind"], prunedVerify)
	}
}

// TestStoreCheckFailsOnACorruptCopy is the exit status half of the refusal. `aegisctl store
// check` printing a bad verdict and exiting 0 is worse than not printing it: a script that
// chains check into restore walks past the one signal it asked for.
func TestStoreCheckFailsOnACorruptCopy(t *testing.T) {
	if testing.Short() {
		t.Skip("builds aegisctl; skipped in -short")
	}
	dir := t.TempDir()
	aegisctl := buildBinary(t, dir, "aegisctl")
	ctx := context.Background()

	live := filepath.Join(dir, "live.db")
	s, err := storage.Open(ctx, live)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	for i := 0; i < 40; i++ {
		if _, err := s.CreateToken(ctx, storage.Token{
			ID: "tok-corrupt-" + strconv.Itoa(i), AgentID: "agent",
			Prefix: "pfx-" + strconv.Itoa(i), SecretHash: "hash-" + strconv.Itoa(i), Scopes: []string{"read"},
		}); err != nil {
			t.Fatalf("CreateToken: %v", err)
		}
	}
	if _, err := s.DB().ExecContext(ctx, `CREATE TABLE filler (id INTEGER PRIMARY KEY, v BLOB)`); err != nil {
		t.Fatalf("create filler: %v", err)
	}
	blob := bytes.Repeat([]byte("aegis"), 100)
	for i := 0; i < 400; i++ {
		if _, err := s.DB().ExecContext(ctx, `INSERT INTO filler (v) VALUES (?)`, blob); err != nil {
			t.Fatalf("insert filler: %v", err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Damage a page that is in use, not one that is free: free pages overwrite silently and
	// the copy would pass. The offset is found by asking the store's own checker.
	data, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live: %v", err)
	}
	corrupt := filepath.Join(dir, "corrupt.db")
	found := false
	for off := 12288; off+1024 < len(data) && !found; off += 4096 {
		damaged := append([]byte(nil), data...)
		for i := off + 32; i < off+1024; i++ {
			damaged[i] = 0xFF
		}
		if err := os.WriteFile(corrupt, damaged, 0o600); err != nil {
			t.Fatalf("write corrupt copy: %v", err)
		}
		ro, err := storage.OpenReadOnly(ctx, corrupt)
		if err != nil {
			continue
		}
		facts, err := ro.Integrity(ctx)
		_ = ro.Close()
		found = err == nil && facts.Verdict != "ok"
	}
	if !found {
		t.Fatal("could not damage a copy of the store in a way its checker reports")
	}

	out, err := exec.Command(aegisctl, "store", "check", "--db", corrupt).CombinedOutput()
	if err == nil {
		t.Fatalf("store check exited 0 on a corrupt copy: %s", out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 5 {
		t.Fatalf("store check exit = %v, want 5 (the platform failed): %s", err, out)
	}
	if !bytes.Contains(out, []byte("is not a usable store")) {
		t.Fatalf("store check did not say the copy is unusable: %s", out)
	}

	// And the restore refuses it too, leaving the live store alone.
	before, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live before: %v", err)
	}
	if out, err := exec.Command(aegisctl, "store", "restore", "--db", live, "--from", corrupt).CombinedOutput(); err == nil {
		t.Fatalf("store restore accepted a corrupt copy: %s", out)
	}
	after, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live after: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a refused restore changed the live store")
	}
}
