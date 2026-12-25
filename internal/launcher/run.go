package launcher

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"agentguard/internal/alert"
	"agentguard/internal/defaults"
	"agentguard/internal/event"
	"agentguard/internal/hook"
	"agentguard/internal/policy"
	"agentguard/internal/proxy"
)

// ExitError means the child agent ran and exited with a non-zero status. The
// CLI should exit with that same status without adding another error message.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("agent exited with status %d", e.Code)
}

// InitPolicy installs the starter policy if none exists. It never overwrites
// an existing policy.
func InitPolicy(paths Paths) (string, error) {
	if err := os.MkdirAll(paths.ConfigDir, 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(paths.PolicyFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("policy already exists at %s; refusing to overwrite it", paths.PolicyFile)
		}
		return "", err
	}
	if _, err := f.Write(defaults.PolicyYAML); err != nil {
		_ = f.Close()
		_ = os.Remove(paths.PolicyFile)
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return paths.PolicyFile, nil
}

// Run starts one sandboxed agent session. Every setup failure returns an error
// before the requested command is started; there is no unsandboxed fallback.
func Run(projectArg string, command []string) (retErr error) {
	paths, err := ResolvePaths()
	if err != nil {
		return err
	}
	project, err := ValidateProject(projectArg, paths)
	if err != nil {
		return err
	}
	cfg, err := policy.Load(paths.PolicyFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no policy at %s; run 'agentguard init' to install the starter policy", paths.PolicyFile)
		}
		return err
	}
	bwrap, err := findBwrap()
	if err != nil {
		return err
	}
	if err := probeBwrap(bwrap); err != nil {
		return err
	}
	cmdSpec, err := resolveCommand(command, project)
	if err != nil {
		return err
	}
	agentguardExe, err := os.Executable()
	if err != nil {
		return err
	}
	agentguardExe, err = filepath.EvalSymlinks(agentguardExe)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(paths.StateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := os.MkdirAll(paths.SandboxHome, 0o700); err != nil {
		return fmt.Errorf("create sandbox home: %w", err)
	}
	if err := os.Chmod(paths.SandboxHome, 0o700); err != nil {
		return fmt.Errorf("protect sandbox home: %w", err)
	}
	logger, err := event.Open(paths.LogFile)
	if err != nil {
		return err
	}
	defer func() {
		if err := logger.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("close audit log: %w", err)
		}
	}()

	alerts := alert.New(os.Stderr, 300*time.Millisecond, notifyCommand())
	defer alerts.Close()
	record := func(ev event.Event) {
		if err := logger.Record(ev); err != nil {
			fmt.Fprintf(os.Stderr, "agentguard: warning: cannot write audit log: %v\n", err)
		}
		alerts.Observe(ev)
	}

	runtimeDir, err := os.MkdirTemp("", "agentguard-")
	if err != nil {
		return fmt.Errorf("create runtime directory: %w", err)
	}
	defer os.RemoveAll(runtimeDir)
	socketsDir := filepath.Join(runtimeDir, "sockets")
	if err := os.MkdirAll(socketsDir, 0o755); err != nil {
		return err
	}

	proxySock := filepath.Join(socketsDir, "proxy.sock")
	proxyLn, err := net.Listen("unix", proxySock)
	if err != nil {
		return fmt.Errorf("listen on proxy socket: %w", err)
	}
	if err := os.Chmod(proxySock, 0o600); err != nil {
		_ = proxyLn.Close()
		return err
	}
	proxySrv := proxy.New(cfg, record)
	go func() {
		if err := proxySrv.Serve(proxyLn); err != nil {
			fmt.Fprintf(os.Stderr, "agentguard: proxy server stopped: %v\n", err)
		}
	}()
	defer proxySrv.Close()

	hookSock := filepath.Join(socketsDir, "hook.sock")
	hookLn, err := net.Listen("unix", hookSock)
	if err != nil {
		return fmt.Errorf("listen on hook socket: %w", err)
	}
	if err := os.Chmod(hookSock, 0o600); err != nil {
		_ = hookLn.Close()
		return err
	}
	hookSrv := hook.NewServer(hookLn, func(target, reason string) {
		// Hook reports originate inside the sandbox: treat them as untrusted
		// alerts, never as a decision. The server sanitizes both fields.
		record(event.New("hook", target, "alert", reason))
	})
	go func() {
		if err := hookSrv.Serve(); err != nil {
			fmt.Fprintf(os.Stderr, "agentguard: hook server stopped: %v\n", err)
		}
	}()
	defer hookSrv.Close()

	stage, err := prepareStage(runtimeDir, project, agentguardExe, cmdSpec)
	if err != nil {
		return err
	}
	defer cleanupPlaceholders(stage)
	args := buildBwrapArgs(paths, project, socketsDir, stage, cmdSpec)
	bwrapCmd := exec.Command(bwrap, args...)
	bwrapCmd.Stdin = os.Stdin
	bwrapCmd.Stdout = os.Stdout
	bwrapCmd.Stderr = os.Stderr
	// The host environment is not passed to bubblewrap at all. --clearenv then
	// clears the sandbox child's environment before the explicit --setenv list.
	bwrapCmd.Env = []string{}
	if err := bwrapCmd.Start(); err != nil {
		return fmt.Errorf("start bubblewrap: %w", err)
	}
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if s, ok := sig.(syscall.Signal); ok && bwrapCmd.Process != nil {
					// bwrap uses --new-session, so its PID is its process-group
					// leader. Deliver terminal/termination signals to that group.
					if err := syscall.Kill(-bwrapCmd.Process.Pid, s); err != nil {
						_ = bwrapCmd.Process.Signal(sig)
					}
				}
			case <-done:
				return
			}
		}
	}()
	waitErr := bwrapCmd.Wait()
	signal.Stop(sigCh)
	close(done)
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code := exitErr.ExitCode()
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				code = 128 + int(ws.Signal())
			}
			if code < 0 {
				code = 1
			}
			return &ExitError{Code: code}
		}
		return fmt.Errorf("wait for bubblewrap: %w", waitErr)
	}
	return nil
}
