package launcher

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func within(child, parent string) bool {
	if child == "" || parent == "" {
		return false
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func overlaps(a, b string) bool {
	return within(a, b) || within(b, a)
}

// ValidateProject canonicalizes project and refuses folders whose read-write
// mount would expose AgentGuard's own state or the real home. A normal project
// below the real home is allowed; only the home itself and its ancestors are
// refused.
func ValidateProject(project string, paths Paths) (string, error) {
	if strings.TrimSpace(project) == "" {
		return "", errors.New("--project must name a directory")
	}
	abs, err := filepath.Abs(project)
	if err != nil {
		return "", fmt.Errorf("resolve project path: %w", err)
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("project %q: %w", project, err)
	}
	abs = filepath.Clean(abs)
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("project %q: %w", project, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("project %q is not a directory", project)
	}

	home := filepath.Clean(paths.Home)
	if abs == string(filepath.Separator) {
		return "", errors.New("refusing project '/': it would expose the whole filesystem")
	}
	if abs == home {
		return "", fmt.Errorf("refusing project %q: it is the real home directory", abs)
	}
	if within(home, abs) {
		return "", fmt.Errorf("refusing project %q: it is a parent of the real home directory", abs)
	}
	// AgentGuard's policy, log, and private home must never be inside (or an
	// ancestor of) the read-write project mount.
	if overlaps(abs, paths.ConfigDir) {
		return "", fmt.Errorf("refusing project %q: it overlaps AgentGuard's policy directory %q", abs, paths.ConfigDir)
	}
	if overlaps(abs, paths.StateDir) {
		return "", fmt.Errorf("refusing project %q: it overlaps AgentGuard's state directory %q", abs, paths.StateDir)
	}
	// Do not allow the project to be mounted over sandbox system destinations
	// or AgentGuard's injected read-only files.
	for _, dest := range []string{"/tmp", "/proc", "/dev", "/sys", "/run", "/boot"} {
		if abs == dest || within(dest, abs) {
			return "", fmt.Errorf("refusing project %q: it overlaps the sandbox path %q", abs, dest)
		}
	}
	// These sandbox destinations are mounted after the project. Reject both
	// ancestors and descendants, otherwise a project under /home/agent or
	// /opt/agentguard could be hidden by, or replace, AgentGuard's mounts.
	for _, dest := range []string{"/opt/agentguard", "/etc/claude-code", "/home/agent"} {
		if overlaps(abs, dest) {
			return "", fmt.Errorf("refusing project %q: it overlaps the sandbox path %q", abs, dest)
		}
	}
	for _, tree := range []string{"/etc", "/proc", "/sys", "/dev", "/run", "/boot"} {
		if within(abs, tree) {
			return "", fmt.Errorf("refusing project %q: system configuration trees cannot be projects", abs)
		}
	}
	for _, dest := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/opt", "/home"} {
		if abs == dest {
			return "", fmt.Errorf("refusing project %q: choose a project directory, not a system root", abs)
		}
	}
	// These well-known real-home secret directories are never sensible project
	// folders for this demo. (This list is a safety net, not exhaustive.)
	for _, name := range []string{".ssh", ".aws", ".gnupg", ".kube", ".docker", ".password-store"} {
		if overlaps(abs, canonicalPath(filepath.Join(home, name))) {
			return "", fmt.Errorf("refusing project %q: it overlaps sensitive directory ~/%s", abs, name)
		}
	}
	return abs, nil
}
