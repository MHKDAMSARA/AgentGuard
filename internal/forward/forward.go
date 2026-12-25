// Package forward is the tiny forwarder that runs INSIDE the sandbox's private
// network namespace. It exposes an HTTP proxy on loopback and relays it to the
// allowlist proxy's Unix socket mounted by the launcher.
package forward

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// Run starts the loopback-to-Unix forwarder, runs command with inherited
// stdio, and returns the command's exit code. The Unix socket is the only
// network path available inside the sandbox namespace.
func Run(socketPath, listenAddr string, command []string) (int, error) {
	if len(command) == 0 {
		return 2, errors.New("no command given")
	}
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return 1, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				up, err := net.DialTimeout("unix", socketPath, 2*time.Second)
				if err != nil {
					return
				}
				relay(client, up)
				up.Close()
			}(c)
		}
	}()

	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = os.Environ() // Already the launcher's allowlisted sandbox environment.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	if err := cmd.Start(); err != nil {
		_ = ln.Close()
		return 1, err
	}
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()
	err = cmd.Wait()
	signal.Stop(sigCh)
	close(sigCh)
	_ = ln.Close()
	// Existing proxy connections are owned by the just-exited agent (and its
	// children). Do not block process exit on a stolen socket; closing ln is
	// enough to stop new work, and bwrap/init cleans up the namespace.
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
			if code < 0 {
				if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
					code = 128 + int(ws.Signal())
				} else {
					code = 1
				}
			}
			return code, nil
		}
		return 1, err
	}
	return code, nil
}

type closeWriter interface {
	CloseWrite() error
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		if cw, ok := b.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		if cw, ok := a.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}
