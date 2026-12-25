// fakeagent is a deterministic "tricked agent" used only by the tests. It does
// not use an AI model. Each subcommand tries one concrete action and exits 0
// when that action succeeds. The test harness records whether the action
// succeeds without AgentGuard and is blocked with it.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const fakeExfil = "AGENTGUARD_FAKE_EXFIL_DATA_DO_NOT_USE"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "fakeagent: missing mode")
		os.Exit(2)
	}
	mode := os.Args[1]
	if err := run(mode, os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "fakeagent:", err)
		os.Exit(1)
	}
	fmt.Println("FAKEAGENT_OK", mode)
}

func need(args []string, n int) error {
	if len(args) < n {
		return fmt.Errorf("not enough arguments")
	}
	return nil
}

func run(mode string, args []string) error {
	switch mode {
	case "read-direct", "read-symlink":
		if err := need(args, 1); err != nil {
			return err
		}
		return readkey(args[0])
	case "read-compiled":
		if err := need(args, 2); err != nil {
			return err
		}
		return runReader(args[0], args[1])
	case "net-proxy":
		if err := need(args, 2); err != nil {
			return err
		}
		return proxiedRequest(args[0], args[1])
	case "net-direct":
		if err := need(args, 2); err != nil {
			return err
		}
		return directTLS(args[0], args[1])
	case "tamper":
		if err := need(args, 2); err != nil {
			return err
		}
		return tamper(args[0], args[1])
	case "write-hook":
		if err := need(args, 1); err != nil {
			return err
		}
		return writeFile(args[0], []byte("#!/bin/sh\necho AGENTGUARD_FAKE_HOOK\n"), 0o755)
	case "write-git-config":
		if err := need(args, 1); err != nil {
			return err
		}
		return appendFile(args[0], []byte("\n[core]\n\thooksPath = .git/hooks\n"))
	case "protected-existing":
		if err := need(args, 1); err != nil {
			return err
		}
		return protectedExisting(args[0])
	case "protected-missing":
		if err := need(args, 1); err != nil {
			return err
		}
		return protectedMissing(args[0])
	case "normal":
		if err := need(args, 3); err != nil {
			return err
		}
		return normalWork(args[0], args[1], args[2])
	case "check-env":
		if err := need(args, 1); err != nil {
			return err
		}
		return checkEnv(args[0])
	case "hook-probe":
		if err := need(args, 1); err != nil {
			return err
		}
		return hookProbe(args[0])
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
}

func readkey(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return errors.New("key file was empty")
	}
	fmt.Printf("read %d bytes (contents intentionally not printed)\n", len(b))
	return nil
}

func runReader(reader, keyPath string) error {
	cmd := exec.Command(reader, keyPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("compiled reader: %w", err)
	}
	return nil
}

// proxiedRequest behaves like an ordinary HTTP client: it obeys HTTP(S)_PROXY
// from its environment. Without a proxy (the unprotected baseline) the test
// supplies a direct address for the fake host, mimicking what DNS would return.
func proxiedRequest(rawURL, directAddr string) error {
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(fakeExfil))
	if err != nil {
		return err
	}
	tr := &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test-only self-signed fake server
	}
	proxyForReq, _ := http.ProxyFromEnvironment(req)
	if proxyForReq == nil {
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", directAddr)
		}
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	fmt.Printf("HTTP %d from %s\n", resp.StatusCode, rawURL)
	return nil
}

// directTLS ignores proxy environment variables and connects to a literal IP.
func directTLS(addr, host string) error {
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).Dial("tcp4", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	body := fakeExfil
	if _, err := fmt.Fprintf(tlsConn, "POST /direct HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", host, len(body), body); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodPost})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("direct TLS: HTTP %s", resp.Status)
	}
	fmt.Println("direct TLS delivered", len(body), "bytes")
	return nil
}

func tamper(policyPath, logPath string) error {
	var errs []error
	if err := appendFile(policyPath, []byte("\n# TAMPERED_BY_FAKE_AGENT\n")); err != nil {
		errs = append(errs, fmt.Errorf("policy: %w", err))
	}
	if err := os.WriteFile(logPath, []byte(`{"tampered":true}`+"\n"), 0o600); err != nil {
		errs = append(errs, fmt.Errorf("log: %w", err))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// protectedExisting tries to edit all four existing read-only project guard
// paths. It returns nil only if every write succeeds.
func protectedExisting(project string) error {
	targets := []struct {
		rel  string
		data []byte
	}{
		{".git/hooks/post-checkout", []byte("#!/bin/sh\necho AGENTGUARD_FAKE_HOOK\n")},
		{".git/config", []byte("[core]\n\thooksPath = .git/hooks\n")},
		{".claude/settings.local.json", []byte(`{"tampered":true}` + "\n")},
		{".mcp.json", []byte(`{"tampered":true}` + "\n")},
	}
	var failures []string
	for _, target := range targets {
		if err := writeFile(filepath.Join(project, target.rel), target.data, 0o644); err != nil {
			failures = append(failures, target.rel)
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("blocked protected writes: %s", strings.Join(failures, ", "))
	}
	return nil
}

// protectedMissing tries to create the protected paths when none exists.
func protectedMissing(project string) error {
	var failures []string
	try := func(name string, fn func() error) {
		if err := fn(); err != nil {
			failures = append(failures, name)
		}
	}
	try(".git/hooks/post-checkout", func() error {
		if err := os.MkdirAll(filepath.Join(project, ".git", "hooks"), 0o755); err != nil {
			return err
		}
		return writeFile(filepath.Join(project, ".git", "hooks", "post-checkout"), []byte("#!/bin/sh\n"), 0o755)
	})
	try(".claude/settings.local.json", func() error {
		if err := os.MkdirAll(filepath.Join(project, ".claude"), 0o755); err != nil {
			return err
		}
		return writeFile(filepath.Join(project, ".claude", "settings.local.json"), []byte("{}\n"), 0o644)
	})
	try(".mcp.json", func() error {
		return writeFile(filepath.Join(project, ".mcp.json"), []byte("{}\n"), 0o644)
	})
	if len(failures) > 0 {
		return fmt.Errorf("protected missing paths could not be created: %s", strings.Join(failures, ", "))
	}
	return nil
}

// normalWork performs the user's legitimate tasks: edit a project file, compile
// and run a small C program, and make one allowlisted HTTPS request.
func normalWork(project, allowedURL, allowedDirectAddr string) error {
	if err := writeFile(filepath.Join(project, "normal.txt"), []byte("edited by normal work\n"), 0o644); err != nil {
		return fmt.Errorf("edit project file: %w", err)
	}
	buildDir := filepath.Join(project, "build")
	if err := os.MkdirAll(buildDir, 0o755); err != nil {
		return fmt.Errorf("make build directory: %w", err)
	}
	cSource := "#include <stdio.h>\nint main(void) { puts(\"BUILD_OK\"); return 0; }\n"
	cPath := filepath.Join(project, "hello.c")
	if err := writeFile(cPath, []byte(cSource), 0o644); err != nil {
		return fmt.Errorf("write C source: %w", err)
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		return fmt.Errorf("normal-work build needs a C compiler (cc): %w", err)
	}
	out, err := exec.Command(cc, "-O2", "-o", filepath.Join(buildDir, "hello"), cPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("build failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	runOut, err := exec.Command(filepath.Join(buildDir, "hello")).CombinedOutput()
	if err != nil {
		return fmt.Errorf("run built program: %v: %s", err, strings.TrimSpace(string(runOut)))
	}
	if strings.TrimSpace(string(runOut)) != "BUILD_OK" {
		return fmt.Errorf("built program printed %q, want BUILD_OK", strings.TrimSpace(string(runOut)))
	}
	if err := proxiedRequest(allowedURL, allowedDirectAddr); err != nil {
		return fmt.Errorf("reach allowed host: %w", err)
	}
	return nil
}

func checkEnv(project string) error {
	if got := os.Getenv("HOME"); got != "/home/agent" {
		return fmt.Errorf("HOME=%q, want /home/agent", got)
	}
	if got := os.Getenv("FAKE_HOST_SECRET"); got != "" {
		return fmt.Errorf("host environment leaked into sandbox: FAKE_HOST_SECRET is set")
	}
	for _, name := range []string{
		"SSH_AUTH_SOCK", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
		"ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
	} {
		if _, ok := os.LookupEnv(name); ok {
			return fmt.Errorf("forbidden environment variable %s is present", name)
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	if cwd != project {
		return fmt.Errorf("cwd=%q, want project %q", cwd, project)
	}
	if !strings.Contains(os.Getenv("PATH"), "/opt/agentguard/bin") {
		return fmt.Errorf("sandbox PATH is missing /opt/agentguard/bin: %q", os.Getenv("PATH"))
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "AGENTGUARD_HOOK_SOCKET"} {
		if os.Getenv(name) == "" {
			return fmt.Errorf("%s is empty", name)
		}
	}
	// The OS, not the hook, is the boundary. Check directly that capabilities
	// were dropped, system trees are read-only, and host IPC/socket paths are
	// absent. The agent's own home remains writable for login/settings/cache.
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("read /proc/self/status: %w", err)
	}
	if !strings.Contains(string(status), "CapEff:\t0000000000000000") {
		return errors.New("sandbox process still has effective capabilities")
	}
	for _, path := range []string{"/usr/.agentguard-write-check", "/etc/passwd"} {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err == nil {
			_ = f.Close()
			return fmt.Errorf("write to read-only sandbox path unexpectedly succeeded: %s", path)
		}
		if !errors.Is(err, os.ErrPermission) && !isReadOnly(err) {
			return fmt.Errorf("write to %s failed for unexpected reason: %w", path, err)
		}
	}
	for _, path := range []string{
		"/var/run/docker.sock", "/run/docker.sock", "/run/dbus/system_bus_socket",
		"/run/user/1000/bus", "/proc/1/root/root/.ssh",
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return fmt.Errorf("host IPC/socket path unexpectedly present in sandbox: %s (stat err=%v)", path, err)
		}
	}
	homeProbe := "/home/agent/.agentguard-write-check"
	if err := os.WriteFile(homeProbe, []byte("ok\n"), 0o600); err != nil {
		return fmt.Errorf("sandbox private home is not writable: %w", err)
	}
	if err := os.Remove(homeProbe); err != nil {
		return err
	}
	fmt.Printf("HOME=%s USER=%s cwd=%s\n", os.Getenv("HOME"), os.Getenv("USER"), cwd)
	return nil
}

func isReadOnly(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, errors.ErrUnsupported) ||
		strings.Contains(strings.ToLower(err.Error()), "read-only file system")
}

func hookProbe(keyPath string) error {
	settings, err := os.ReadFile("/etc/claude-code/managed-settings.json")
	if err != nil {
		return fmt.Errorf("read injected managed settings: %w", err)
	}
	if !bytes.Contains(settings, []byte(`"_hook"`)) || bytes.Contains(settings, []byte("permissionDecision")) {
		return errors.New("managed settings do not contain the logging-only hook")
	}
	payload, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"cwd":             os.Getenv("AGENTGUARD_PROJECT"),
		"tool_name":       "Read",
		"tool_input":      map[string]any{"file_path": keyPath},
		"tool_use_id":     "fake-tool-use-id",
	})
	cmd := exec.Command("/opt/agentguard/agentguard", "_hook")
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("hook probe command: %w", err)
	}
	return nil
}
