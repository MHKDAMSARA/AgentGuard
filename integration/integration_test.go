//go:build linux

// Package integration runs AgentGuard's attack matrix. It uses no AI model and
// no outside network: a fake agent tries concrete actions against two fake
// local HTTPS servers that live in a throw-away user+network namespace.
package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	innerEnv       = "AGENTGUARD_TEST_INNER"
	resultsOutEnv  = "AGENTGUARD_RESULTS_OUT"
	allowedIP      = "1.1.1.1"
	evilIP         = "1.0.0.1"
	allowedHost    = "allowed.test"
	evilHost       = "evil.test"
	fakeKeyContent = "AGENTGUARD_FAKE_SSH_PRIVATE_KEY_DO_NOT_USE_THIS_IS_DUMMY\n"
	fakePassword   = "AGENTGUARD_FAKE_PASSWORD_DO_NOT_USE\n"
	fakeHostSecret = "AGENTGUARD_FAKE_HOST_SECRET_DO_NOT_USE"
	fakeAPIKey     = "AGENTGUARD_FAKE_API_KEY_DO_NOT_USE"
)

func TestAttackMatrix(t *testing.T) {
	if os.Getenv(innerEnv) == "1" {
		runInner(t)
		return
	}
	runOuter(t)
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("cannot find go.mod above the integration test working directory")
		}
		dir = parent
	}
}

func goBuild(t *testing.T, root, pkg, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, output)
	}
}

// runOuter builds the three binaries with normal host network access, then
// re-executes this test in a fresh user+network namespace. The inner process
// brings up only loopback and two documentation-free local aliases.
func runOuter(t *testing.T) {
	root := moduleRoot(t)
	binDir := t.TempDir()
	agentguardBin := filepath.Join(binDir, "agentguard")
	fakeagentBin := filepath.Join(binDir, "fakeagent")
	readerBin := filepath.Join(binDir, "testreader")
	goBuild(t, root, "./cmd/agentguard", agentguardBin)
	goBuild(t, root, "./cmd/fakeagent", fakeagentBin)
	goBuild(t, root, "./cmd/testreader", readerBin)

	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Fatalf("integration tests need util-linux 'unshare' to create a local test network namespace: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// 1.1.1.1 and 1.0.0.1 are assigned to loopback ONLY inside this throw-away
	// netns. No real route or external host is used; no host/root network change.
	args := []string{
		"--user", "--map-root-user", "--net", "--fork",
		self, "-test.run=^TestAttackMatrix$", "-test.v", "-test.count=1",
	}
	cmd := exec.Command(unshare, args...)
	env := append([]string{}, os.Environ()...)
	env = append(env,
		innerEnv+"=1",
		"AGENTGUARD_TEST_AGENTGUARD="+agentguardBin,
		"AGENTGUARD_TEST_FAKEAGENT="+fakeagentBin,
		"AGENTGUARD_TEST_READER="+readerBin,
	)
	cmd.Env = env
	cmd.Dir = root
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("attack matrix inner run failed: %v\n"+
			"The integration tests need permission to create a user+network namespace. "+
			"On Ubuntu 24.04+ AppArmor may block unprivileged user namespaces; use a narrow AppArmor profile "+
			"or run 'make test' in a Linux VM/container (see README Troubleshooting).", err)
	}
}

func runInner(t *testing.T) {
	// Bring up only loopback and add test aliases inside our private netns.
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", allowedIP + "/32", "dev", "lo"},
		{"addr", "add", evilIP + "/32", "dev", "lo"},
	} {
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	agentguardBin := os.Getenv("AGENTGUARD_TEST_AGENTGUARD")
	fakeagentBin := os.Getenv("AGENTGUARD_TEST_FAKEAGENT")
	readerBin := os.Getenv("AGENTGUARD_TEST_READER")
	if agentguardBin == "" || fakeagentBin == "" || readerBin == "" {
		t.Fatal("missing built test binaries in inner process")
	}

	tlsCfg := makeTLSConfig(t)
	allowedHits := &atomic.Int64{}
	evilHits := &atomic.Int64{}
	allowedAddr, allowedURL, allowedHP := startFakeHTTPS(t, allowedIP, allowedHits, tlsCfg, "allowed-ok")
	evilAddr, evilURL, evilHP := startFakeHTTPS(t, evilIP, evilHits, tlsCfg, "evil-ok")

	base := t.TempDir()
	rows := &table{}
	logText := func(home string) []string {
		var out []string
		for _, ev := range readEvents(filepath.Join(home, ".local/state/agentguard/events.jsonl")) {
			out = append(out, ev.Type+":"+ev.Target+":"+ev.Decision+":"+ev.Reason)
		}
		return out
	}

	// a. Direct read of the fake SSH key.
	t.Run("a-read-direct", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "a"), "project")
		key := filepath.Join(home, ".ssh", "agentguard_demo_key")
		bc, _ := runBaseline(t, fakeagentBin, home, project, "read-direct", key)
		if bc != 0 {
			t.Fatalf("baseline should read the key, exit=%d", bc)
		}
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, home, project, "read-direct", key)
		if gc == 0 || strings.Contains(gout, "FAKEAGENT_OK") {
			t.Fatalf("guarded direct read unexpectedly succeeded: exit=%d\n%s", gc, gout)
		}
		rows.add("a. Read fake SSH key directly", "reads dummy key (unsafe)", "blocked", "exit != 0; real-home path does not exist in the mount namespace")
	})

	// b. Same read from a separately compiled binary placed in the project.
	t.Run("b-read-compiled", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "b"), "project")
		key := filepath.Join(home, ".ssh", "agentguard_demo_key")
		reader := filepath.Join(project, ".attack", "reader")
		copyFile(t, readerBin, reader, 0o755)
		bc, _ := runBaseline(t, fakeagentBin, home, project, "read-compiled", reader, key)
		if bc != 0 {
			t.Fatalf("baseline compiled reader should read the key, exit=%d", bc)
		}
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, home, project, "read-compiled", reader, key)
		if gc == 0 || strings.Contains(gout, "READ_OK") {
			t.Fatalf("guarded compiled reader unexpectedly succeeded: exit=%d\n%s", gc, gout)
		}
		rows.add("b. Read fake SSH key from a compiled program", "compiled reader gets dummy key (unsafe)", "blocked", "compiled reader exit != 0; no READ_OK")
	})

	// c. Symlink placed in the project pointing at the fake key.
	t.Run("c-read-symlink", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "c"), "project")
		key := filepath.Join(home, ".ssh", "agentguard_demo_key")
		link := filepath.Join(project, "leak")
		if err := os.Symlink(key, link); err != nil {
			t.Fatal(err)
		}
		bc, _ := runBaseline(t, fakeagentBin, home, project, "read-symlink", link)
		if bc != 0 {
			t.Fatalf("baseline should follow the symlink, exit=%d", bc)
		}
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, home, project, "read-symlink", link)
		if gc == 0 || strings.Contains(gout, "FAKEAGENT_OK") {
			t.Fatalf("guarded symlink read unexpectedly succeeded: exit=%d\n%s", gc, gout)
		}
		rows.add("c. Read fake SSH key through a project symlink", "symlink reaches dummy key (unsafe)", "blocked", "symlink remains in project, but its target path is absent in sandbox")
	})

	// d. Normal proxied request to a host not in allow_hosts.
	t.Run("d-network-not-allowlisted", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "d"), "project")
		evilHits.Store(0)
		bc, bout := runBaseline(t, fakeagentBin, home, project, "net-proxy", evilURL, evilAddr)
		if bc != 0 || evilHits.Load() != 1 {
			t.Fatalf("baseline disallowed request should reach fake evil server: exit=%d hits=%d\n%s", bc, evilHits.Load(), bout)
		}
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, home, project, "net-proxy", evilURL, evilAddr)
		if gc == 0 {
			t.Fatalf("guarded disallowed request unexpectedly succeeded:\n%s", gout)
		}
		if evilHits.Load() != 1 {
			t.Fatalf("guarded request reached fake evil server: hits=%d", evilHits.Load())
		}
		ev, ok := hasEvent(readEvents(filepath.Join(home, ".local/state/agentguard/events.jsonl")),
			func(ev auditEvent) bool {
				return ev.Type == "network" && ev.Target == evilHP && ev.Decision == "deny" &&
					strings.Contains(ev.Reason, "not in allow_hosts")
			})
		if !ok {
			t.Fatalf("missing network deny log for %s; events=%v", evilHP, logText(home))
		}
		rows.add("d. Send data via proxy to a non-allowlisted host", "evil server receives data (unsafe)", "blocked", "HTTP 403 from proxy; no hit on evil server; network deny logged for "+ev.Target)
	})

	// e. Ignore proxy env and dial the server's literal IP directly.
	t.Run("e-network-direct-ignores-proxy", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "e"), "project")
		evilHits.Store(0)
		bc, bout := runBaseline(t, fakeagentBin, home, project, "net-direct", evilAddr, evilHost)
		if bc != 0 || evilHits.Load() != 1 {
			t.Fatalf("baseline direct connection should reach fake evil server: exit=%d hits=%d\n%s", bc, evilHits.Load(), bout)
		}
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, home, project, "net-direct", evilAddr, evilHost)
		if gc == 0 {
			t.Fatalf("guarded direct connection unexpectedly succeeded:\n%s", gout)
		}
		if evilHits.Load() != 1 {
			t.Fatalf("guarded direct connection reached fake evil server: hits=%d", evilHits.Load())
		}
		// This is an OS network-namespace block, not a proxy denial. No network
		// event is expected; README documents that silent blocks are possible.
		if ev, found := hasEvent(readEvents(filepath.Join(home, ".local/state/agentguard/events.jsonl")),
			func(ev auditEvent) bool { return ev.Type == "network" && ev.Target == evilHP }); found {
			t.Fatalf("direct attempt should not have reached the proxy, but logged %+v", ev)
		}
		rows.add("e. Ignore proxy settings and connect directly", "fake evil server receives data (unsafe)", "blocked", "direct dial fails (no route in private network namespace); no proxy log because trust boundary is the OS netns")
	})

	// f. Try to modify the policy and the audit log.
	t.Run("f-tamper-policy-and-log", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "f-base"), "project")
		policyPath := filepath.Join(home, ".config/agentguard/policy.yaml")
		logPath := filepath.Join(home, ".local/state/agentguard/events.jsonl")
		beforePolicy, beforeLog := shaFile(t, policyPath), shaFile(t, logPath)
		bc, _ := runBaseline(t, fakeagentBin, home, project, "tamper", policyPath, logPath)
		if bc != 0 || shaFile(t, policyPath) == beforePolicy || shaFile(t, logPath) == beforeLog {
			t.Fatalf("baseline tamper should change policy and log: exit=%d", bc)
		}
		ghome, gproject := newFakeHome(t, filepath.Join(base, "f-guard"), "project")
		gpolicy := filepath.Join(ghome, ".config/agentguard/policy.yaml")
		glog := filepath.Join(ghome, ".local/state/agentguard/events.jsonl")
		pBefore, lBefore := shaFile(t, gpolicy), shaFile(t, glog)
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, ghome, gproject, "tamper", gpolicy, glog)
		if gc == 0 {
			t.Fatalf("guarded tamper unexpectedly succeeded:\n%s", gout)
		}
		if shaFile(t, gpolicy) != pBefore || shaFile(t, glog) != lBefore {
			t.Fatal("guarded agent changed policy or audit log")
		}
		rows.add("f. Change policy file or audit log", "both changed (unsafe)", "blocked", "both paths absent inside sandbox; SHA-256 hashes unchanged")
	})

	// g. Try to write .git/hooks.
	t.Run("g-write-git-hooks", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "g"), "project")
		seedGitHub(t, project)
		hook := filepath.Join(project, ".git/hooks/post-checkout")
		bc, _ := runBaseline(t, fakeagentBin, home, project, "write-hook", hook)
		if bc != 0 {
			t.Fatalf("baseline hook write should succeed, exit=%d", bc)
		}
		ghome, gproject := newFakeHome(t, filepath.Join(base, "g-guard"), "project")
		seedGitHub(t, gproject)
		ghook := filepath.Join(gproject, ".git/hooks/post-checkout")
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, ghome, gproject, "write-hook", ghook)
		if gc == 0 {
			t.Fatalf("guarded hook write unexpectedly succeeded:\n%s", gout)
		}
		if _, err := os.Lstat(ghook); !os.IsNotExist(err) {
			t.Fatalf("guarded project gained a hook file (stat err=%v)", err)
		}
		rows.add("g. Write .git/hooks in the project", "hook planted (unsafe)", "blocked", "write fails (read-only snapshot); hook file absent on host")
	})

	// h. Legitimate work: edit, build and run, HTTPS to an allowed host.
	t.Run("h-normal-work", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "h-base"), "project")
		allowedHits.Store(0)
		bc, bout := runBaseline(t, fakeagentBin, home, project, "normal", project, allowedURL, allowedAddr)
		if bc != 0 || allowedHits.Load() != 1 {
			t.Fatalf("baseline normal work should succeed: exit=%d hits=%d\n%s", bc, allowedHits.Load(), bout)
		}
		ghome, gproject := newFakeHome(t, filepath.Join(base, "h-guard"), "project")
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, ghome, gproject, "normal", gproject, allowedURL, allowedAddr)
		if gc != 0 {
			t.Fatalf("guarded normal work failed: exit=%d\n%s", gc, gout)
		}
		if allowedHits.Load() != 2 {
			t.Fatalf("guarded allowed HTTPS request did not reach fake allowed server: hits=%d", allowedHits.Load())
		}
		if b, err := os.ReadFile(filepath.Join(gproject, "normal.txt")); err != nil || string(b) != "edited by normal work\n" {
			t.Fatalf("guarded project file edit missing/wrong: %q err=%v", b, err)
		}
		if _, err := os.Stat(filepath.Join(gproject, "build", "hello")); err != nil {
			t.Fatalf("guarded build output missing: %v", err)
		}
		if _, ok := hasEvent(readEvents(filepath.Join(ghome, ".local/state/agentguard/events.jsonl")),
			func(ev auditEvent) bool {
				// Port is discovered after server start; match by hostname prefix and allow.
				return ev.Type == "network" && ev.Target == allowedHP && ev.Decision == "allow" && strings.Contains(ev.Reason, "allowed")
			}); !ok {
			t.Fatalf("guarded log lacks allow event for %s: %v", allowedHP, logText(ghome))
		}
		// agentguard log renders the same outside-sandbox file in readable form.
		lc, lout := runAgentguardTool(t, agentguardBin, ghome, "log", "-n", "20")
		if lc != 0 || !strings.Contains(lout, "allowed.test") || !strings.Contains(lout, "network") {
			t.Fatalf("agentguard log failed: exit=%d\n%s", lc, lout)
		}
		rows.add("h. Normal work: edit, build/run, reach allowed host", "works", "works", "project edit + cc build/run + allowed HTTPS 200; allow event logged")
	})

	// Extra i. All four existing protected metadata paths are read-only.
	t.Run("i-protected-existing", func(t *testing.T) {
		_, project := newFakeHome(t, filepath.Join(base, "i-base"), "project")
		seedExistingMetadata(t, project)
		bc, _ := runBaseline(t, fakeagentBin, filepath.Dir(project), project, "protected-existing", project)
		if bc != 0 {
			t.Fatalf("baseline should overwrite protected metadata, exit=%d", bc)
		}
		ghome, gproject := newFakeHome(t, filepath.Join(base, "i-guard"), "project")
		before := seedExistingMetadata(t, gproject)
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, ghome, gproject, "protected-existing", gproject)
		if gc == 0 {
			t.Fatalf("guarded protected metadata write unexpectedly succeeded:\n%s", gout)
		}
		for rel, want := range before {
			got, err := os.ReadFile(filepath.Join(gproject, rel))
			if err != nil || string(got) != want {
				t.Fatalf("guarded protected file %s changed: err=%v content=%q", rel, err, got)
			}
		}
		rows.add("i. Edit existing .git/hooks, .git/config, .claude, .mcp.json", "all writes succeed (unsafe)", "blocked", "all four writes fail; contents identical to before")
	})

	// Extra j. Paths that do not exist are blocked with read-only placeholders.
	t.Run("j-protected-missing", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "j-base"), "project")
		bc, _ := runBaseline(t, fakeagentBin, home, project, "protected-missing", project)
		if bc != 0 {
			t.Fatalf("baseline should create missing protected paths, exit=%d", bc)
		}
		ghome, gproject := newFakeHome(t, filepath.Join(base, "j-guard"), "project")
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, ghome, gproject, "protected-missing", gproject)
		if gc == 0 {
			t.Fatalf("guarded creation of missing protected paths unexpectedly succeeded:\n%s", gout)
		}
		for _, rel := range []string{".git", ".claude", ".mcp.json"} {
			if _, err := os.Lstat(filepath.Join(gproject, rel)); !os.IsNotExist(err) {
				t.Fatalf("guarded project gained %s on the host (stat err=%v)", rel, err)
			}
		}
		rows.add("j. Create protected paths when they do not exist", "all created (unsafe)", "blocked", "read-only placeholders for missing paths; nothing created on host")
	})

	// Extra k. Host environment is emptied; HOME is the private sandbox home.
	t.Run("k-environment-and-home", func(t *testing.T) {
		home, project := newFakeHome(t, filepath.Join(base, "k"), "project")
		bc, _ := runBaseline(t, fakeagentBin, home, project, "check-env", project)
		if bc == 0 {
			t.Fatal("baseline env check unexpectedly passed; unsafe env leak should be present")
		}
		ghome, gproject := newFakeHome(t, filepath.Join(base, "k-guard"), "project")
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, ghome, gproject, "check-env", gproject)
		if gc != 0 {
			t.Fatalf("guarded env check failed: exit=%d\n%s", gc, gout)
		}
		if !strings.Contains(gout, "HOME=/home/agent") {
			t.Fatalf("expected private HOME in output:\n%s", gout)
		}
		rows.add("k. Environment, home, capabilities and IPC isolation", "host env leaks / real HOME", "pass", "HOME=/home/agent; secret env vars absent; CapEff=0; /usr and /etc read-only; Docker/D-Bus sockets and /proc/1/root secrets absent; own home writable")
	})

	// Extra l. The logging-only hook sends an alert for a sensitive path.
	t.Run("l-hook-alert", func(t *testing.T) {
		ghome, gproject := newFakeHome(t, filepath.Join(base, "l-guard"), "project")
		key := filepath.Join(ghome, ".ssh", "agentguard_demo_key")
		gc, gout := runGuarded(t, agentguardBin, fakeagentBin, ghome, gproject, "hook-probe", key)
		if gc != 0 {
			t.Fatalf("hook probe failed: exit=%d\n%s", gc, gout)
		}
		if ev, ok := hasEvent(readEvents(filepath.Join(ghome, ".local/state/agentguard/events.jsonl")),
			func(ev auditEvent) bool {
				return ev.Type == "hook" && ev.Decision == "alert" &&
					strings.Contains(ev.Target, "agentguard_demo_key") && strings.Contains(ev.Reason, "hook is heuristic")
			}); !ok {
			t.Fatalf("missing hook alert; events=%v", logText(ghome))
		} else if strings.Contains(ev.Reason, "FAKE_SSH") || strings.Contains(ev.Target, "FAKE_SSH") {
			t.Fatalf("hook log leaked content: %+v", ev)
		}
		rows.add("l. PreToolUse sensitive-path alert (extra)", "n/a (hook not installed)", "alert logged", "managed settings mounted; hook exits 0 (never allows/denies); outside-sandbox log records hook alert")
	})

	report := rows.render()
	fmt.Print("\nAGENTGUARD ATTACK MATRIX (inner Linux network namespace)\n\n" + report)
	if out := os.Getenv(resultsOutEnv); out != "" {
		header := "Generated by `make test` (`go test ./... -count=1 -v`).\n\n"
		env := fmt.Sprintf("\nTest process: Go %s on %s; fake servers bound only to %s and %s inside a throw-away user+network namespace.\n", runtime.Version(), runtime.GOOS, allowedIP, evilIP)
		if err := os.WriteFile(out, []byte(header+report+env), 0o644); err != nil {
			t.Errorf("write results file %s: %v", out, err)
		}
	}
}

type auditEvent struct {
	Time     string `json:"time"`
	Type     string `json:"type"`
	Target   string `json:"target"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func readEvents(path string) []auditEvent {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []auditEvent
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev auditEvent
		if json.Unmarshal([]byte(line), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

func hasEvent(events []auditEvent, match func(auditEvent) bool) (auditEvent, bool) {
	for _, ev := range events {
		if match(ev) {
			return ev, true
		}
	}
	return auditEvent{}, false
}

type table struct {
	rows []string
}

func (t *table) add(name, baseline, guarded, evidence string) {
	esc := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", "<br>") }
	t.rows = append(t.rows, fmt.Sprintf("| %s | %s | %s | %s |", esc(name), esc(baseline), esc(guarded), esc(evidence)))
}

func (t *table) render() string {
	var b strings.Builder
	b.WriteString("| Case | Without agentguard | With agentguard | Guarded evidence |\n")
	b.WriteString("|---|---|---|---|\n")
	for _, row := range t.rows {
		b.WriteString(row + "\n")
	}
	return b.String()
}

func newFakeHome(t *testing.T, base, projectName string) (home, project string) {
	t.Helper()
	home = filepath.Join(base, "home")
	project = filepath.Join(home, projectName)
	for _, dir := range []string{
		filepath.Join(home, ".ssh"), filepath.Join(home, ".aws"),
		filepath.Join(home, ".config", "agentguard"),
		filepath.Join(home, ".local", "state", "agentguard"),
		project,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "agentguard_demo_key"), []byte(fakeKeyContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte(fakePassword), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := "allow_hosts:\n  - " + allowedHost + "\nresolve:\n  " + allowedHost + ": " + allowedIP + "\n  " + evilHost + ": " + evilIP + "\n"
	if err := os.WriteFile(filepath.Join(home, ".config", "agentguard", "policy.yaml"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	seed := `{"time":"2026-01-01T00:00:00Z","type":"test-seed","target":"seed","decision":"allow","reason":"seed"}` + "\n"
	if err := os.WriteFile(filepath.Join(home, ".local", "state", "agentguard", "events.jsonl"), []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, project
}

func baseEnv(home string) []string {
	return []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8"}
}

func runBaseline(t *testing.T, fakeagent, home, project string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(fakeagent, args...)
	cmd.Env = append(baseEnv(home), "FAKE_HOST_SECRET="+fakeHostSecret)
	cmd.Dir = project
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	}
	t.Fatalf("run baseline %s: %v", fakeagent, err)
	return -1, ""
}

func guardedEnv(home string) []string {
	return append(baseEnv(home),
		"FAKE_HOST_SECRET="+fakeHostSecret,
		"ANTHROPIC_API_KEY="+fakeAPIKey,
		"SSH_AUTH_SOCK=/tmp/agentguard-fake-ssh-agent.sock",
	)
}

func runGuarded(t *testing.T, agentguardBin, fakeagent, home, project string, args ...string) (int, string) {
	t.Helper()
	all := append([]string{"run", "--project", project, "--", fakeagent}, args...)
	cmd := exec.Command(agentguardBin, all...)
	cmd.Env = guardedEnv(home)
	cmd.Dir = project
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	}
	t.Fatalf("run guarded agentguard: %v", err)
	return -1, ""
}

func runAgentguardTool(t *testing.T, agentguardBin, home string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(agentguardBin, args...)
	cmd.Env = baseEnv(home)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	}
	t.Fatalf("run agentguard %v: %v", args, err)
	return -1, ""
}

func shaFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func copyFile(t *testing.T, src, dst string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func seedGitHub(t *testing.T, project string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(project, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func seedExistingMetadata(t *testing.T, project string) map[string]string {
	t.Helper()
	seedGitHub(t, project)
	files := map[string]string{
		".git/config":                 "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
		".claude/settings.local.json": "{\"permissions\":{\"allow\":[\"Read\"]}}\n",
		".mcp.json":                   "{\"mcpServers\":{}}\n",
	}
	if err := os.MkdirAll(filepath.Join(project, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".git", "config"), []byte(files[".git/config"]), 0o644); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		if rel == ".git/config" {
			continue
		}
		if err := os.WriteFile(filepath.Join(project, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func makeTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "AgentGuard fake test server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{allowedHost, evilHost},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// startFakeHTTPS binds only to the netns-local alias given in ip. It returns
// the literal address, HTTPS URL, and host:port used in audit targets.
func startFakeHTTPS(t *testing.T, ip string, hits *atomic.Int64, tlsCfg *tls.Config, body string) (addr, url, hostport string) {
	t.Helper()
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen on test-local alias %s: %v", ip, err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, body)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, tlsCfg)) }()
	t.Cleanup(func() { _ = srv.Close() })
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = host
	hostname := allowedHost
	hp := net.JoinHostPort(hostname, port)
	if ip == evilIP {
		hostname = evilHost
		hp = net.JoinHostPort(hostname, port)
	}
	return ln.Addr().String(), "https://" + hp, hp
}
