// agentguard launches an AI coding agent inside an OS-enforced sandbox.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"agentguard/internal/event"
	"agentguard/internal/forward"
	"agentguard/internal/hook"
	"agentguard/internal/launcher"
)

const usageText = `agentguard - OS-level protection for AI coding agents (Linux demo)

Usage:
  agentguard init
  agentguard run --project <dir> -- <command> [args...]
  agentguard log [-n N]

  agentguard init    write the starter Claude Code policy (never overwrites)
  agentguard run     run the agent sandboxed; no unsandboxed fallback exists
  agentguard log     show recent JSONL audit events in readable form (default 50)

Policy: ~/.config/agentguard/policy.yaml (outside the sandbox)
Log:    ~/.local/state/agentguard/events.jsonl (outside the sandbox)
`

func main() {
	code, err := runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agentguard:", err)
	}
	os.Exit(code)
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2, nil
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stderr)
	case "log":
		return cmdLog(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "_inside":
		code, err := cmdInside(args[1:], stderr)
		return code, err
	case "_hook":
		// This is the logging-only Claude Code PreToolUse hook. It always exits
		// 0 and prints nothing, so it can never allow or deny a tool call.
		hook.Client(os.Getenv("AGENTGUARD_HOOK_SOCKET"), stdin)
		return 0, nil
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0, nil
	default:
		fmt.Fprint(stderr, usageText)
		return 2, fmt.Errorf("unknown command %q", args[0])
	}
}

func cmdRun(args []string, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", "", "project directory (read-write inside the sandbox)")
	if err := fs.Parse(args); err != nil {
		return 2, fmt.Errorf("%w (usage: agentguard run --project DIR -- COMMAND [ARGS...])", err)
	}
	if *project == "" {
		return 2, errors.New("--project is required (usage: agentguard run --project DIR -- COMMAND [ARGS...])")
	}
	command := fs.Args()
	if len(command) == 0 {
		return 2, errors.New("no agent command supplied after --")
	}
	err := launcher.Run(*project, command)
	if err == nil {
		return 0, nil
	}
	var exitErr *launcher.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code, nil
	}
	return 1, err
}

func cmdInit(args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) != 0 {
		return 2, errors.New("usage: agentguard init (takes no arguments)")
	}
	paths, err := launcher.ResolvePaths()
	if err != nil {
		return 1, err
	}
	path, err := launcher.InitPolicy(paths)
	if err != nil {
		return 1, err
	}
	fmt.Fprintf(stdout, "Wrote starter policy to %s\n", path)
	fmt.Fprintln(stdout, "It is a snapshot of Claude Code's documented hosts checked 2026-12-22; review it before first run.")
	return 0, nil
}

func cmdLog(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	n := fs.Int("n", 50, "number of recent events to show")
	if err := fs.Parse(args); err != nil {
		return 2, fmt.Errorf("%w (usage: agentguard log [-n N])", err)
	}
	if fs.NArg() != 0 {
		return 2, errors.New("usage: agentguard log [-n N]")
	}
	if *n <= 0 {
		return 2, errors.New("-n must be positive")
	}
	paths, err := launcher.ResolvePaths()
	if err != nil {
		return 1, err
	}
	events, err := event.ReadLast(paths.LogFile, *n)
	if err != nil {
		return 1, fmt.Errorf("read log: %w", err)
	}
	if len(events) == 0 {
		fmt.Fprintf(stdout, "No events logged yet at %s\n", paths.LogFile)
		return 0, nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tTYPE\tDECISION\tTARGET\tREASON")
	for _, ev := range events {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			event.DisplayTime(ev.Time), displayField(ev.Type), displayField(ev.Decision),
			displayField(ev.Target), displayField(ev.Reason))
	}
	if err := tw.Flush(); err != nil {
		return 1, err
	}
	return 0, nil
}

func displayField(s string) string {
	return event.SafeTarget(s)
}

func cmdInside(args []string, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("_inside", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socket := fs.String("socket", "/run/agentguard/proxy.sock", "host proxy Unix socket")
	listen := fs.String("listen", "127.0.0.1:3128", "loopback listen address inside the private network namespace")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	command := fs.Args()
	if len(command) == 0 {
		return 2, errors.New("_inside: no command")
	}
	code, err := forward.Run(*socket, *listen, command)
	if err != nil {
		fmt.Fprintf(stderr, "agentguard: inside forwarder: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code, nil
}
