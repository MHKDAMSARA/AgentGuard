// Package launcher creates and supervises the bubblewrap sandbox for one agent
// session. All host-only state (policy, logs, sockets, private home) lives
// outside the sandbox except for the two explicitly mounted Unix sockets.
package launcher

import (
	"fmt"
	"os"
	"path/filepath"
)

// Paths are the host-side locations used by AgentGuard. They are derived from
// the real home and are never mounted into the sandbox.
type Paths struct {
	Home        string
	ConfigDir   string
	PolicyFile  string
	StateDir    string
	LogFile     string
	SandboxHome string
}

// ResolvePaths resolves the real home (including symlinks) and all state paths.
func ResolvePaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return Paths{}, fmt.Errorf("cannot determine real home directory: %w", err)
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve real home: %w", err)
	}
	home = canonicalPath(home)
	rawConfigDir := filepath.Join(home, ".config", "agentguard")
	rawStateDir := filepath.Join(home, ".local", "state", "agentguard")
	configDir := canonicalPath(rawConfigDir)
	stateDir := canonicalPath(rawStateDir)
	return Paths{
		Home:        home,
		ConfigDir:   configDir,
		PolicyFile:  canonicalPath(filepath.Join(rawConfigDir, "policy.yaml")),
		StateDir:    stateDir,
		LogFile:     canonicalPath(filepath.Join(rawStateDir, "events.jsonl")),
		SandboxHome: canonicalPath(filepath.Join(rawStateDir, "home")),
	}, nil
}

// canonicalPath resolves symlinks in the existing prefix of p and appends any
// not-yet-existing suffix. This lets validation compare the real locations of
// a symlinked ~/.config or ~/.local with a candidate project.
func canonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	cur := abs
	var missing []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return filepath.Clean(resolved)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
}
