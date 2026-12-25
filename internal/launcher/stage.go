package launcher

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"agentguard/internal/hook"
)

type overlay struct {
	src  string
	dest string
}

type placeholder struct {
	path string
	dir  bool
}

type sandboxStage struct {
	agentguard  string
	emptyDir    string
	emptyFile   string
	settings    string
	commandCopy string // non-empty only when the command must be copied
	etcDir      string
	overlays    []overlay
	// bwrap creates a missing bind-mount destination in the read-write project
	// bind. We remove those still-empty placeholders after the sandbox exits so
	// a missing .git/.claude/.mcp.json stays missing on the host.
	placeholders []placeholder
}

type commandSpec struct {
	hostPath  string // absolute, symlink-resolved host executable
	inside    string // path inside the sandbox
	copyToOpt bool   // copy to /opt/agentguard/bin because it is under the real home
	args      []string
}

// prepareStage copies only small, explicitly selected files outside the
// project. In particular, protected project metadata is snapshotted without
// following symlinks before it is bind-mounted read-only inside the sandbox.
func prepareStage(runtimeDir, project, agentguardExe string, cmd commandSpec) (*sandboxStage, error) {
	stage := filepath.Join(runtimeDir, "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return nil, err
	}
	s := &sandboxStage{
		agentguard: filepath.Join(stage, "agentguard"),
		emptyDir:   filepath.Join(stage, "empty-dir"),
		emptyFile:  filepath.Join(stage, "empty-file"),
		settings:   filepath.Join(stage, "managed-settings.json"),
		etcDir:     filepath.Join(stage, "etc"),
	}
	if err := copyRegular(agentguardExe, s.agentguard, 0o555); err != nil {
		return nil, fmt.Errorf("stage agentguard binary: %w", err)
	}
	if err := os.MkdirAll(s.emptyDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.Chmod(s.emptyDir, 0o555); err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.emptyFile, nil, 0o444); err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.settings, hook.ManagedSettings(), 0o444); err != nil {
		return nil, err
	}
	if err := writeSyntheticEtc(s.etcDir); err != nil {
		return nil, err
	}
	if cmd.copyToOpt {
		s.commandCopy = filepath.Join(stage, "command-"+filepath.Base(cmd.hostPath))
		if err := copyRegular(cmd.hostPath, s.commandCopy, 0o555); err != nil {
			return nil, fmt.Errorf("stage command %s: %w", cmd.hostPath, err)
		}
	}

	// .claude: a directory snapshot, or an empty read-only placeholder. It is
	// never a live bind of an attacker-controlled symlink.
	claudeSrc := filepath.Join(project, ".claude")
	claudeDst := filepath.Join(stage, "snapshot-claude")
	info, err := os.Lstat(claudeSrc)
	switch {
	case os.IsNotExist(err):
		s.placeholders = append(s.placeholders, placeholder{path: claudeSrc, dir: true})
		s.overlays = append(s.overlays, overlay{src: s.emptyDir, dest: claudeSrc})
	case err != nil:
		return nil, err
	case info.IsDir():
		if err := copyTreeNoFollow(claudeSrc, claudeDst); err != nil {
			return nil, fmt.Errorf("snapshot .claude: %w", err)
		}
		s.overlays = append(s.overlays, overlay{src: claudeDst, dest: claudeSrc})
	default:
		return nil, fmt.Errorf("refusing project with a non-directory .claude (symlinks are not followed): %s", claudeSrc)
	}

	// .mcp.json: copy a regular file, or supply an empty read-only placeholder.
	mcpSrc := filepath.Join(project, ".mcp.json")
	info, err = os.Lstat(mcpSrc)
	switch {
	case os.IsNotExist(err):
		s.placeholders = append(s.placeholders, placeholder{path: mcpSrc, dir: false})
		s.overlays = append(s.overlays, overlay{src: s.emptyFile, dest: mcpSrc})
	case err != nil:
		return nil, err
	case info.Mode().IsRegular():
		mcpDst := filepath.Join(stage, "snapshot-mcp.json")
		if err := copyRegular(mcpSrc, mcpDst, 0o444); err != nil {
			return nil, fmt.Errorf("snapshot .mcp.json: %w", err)
		}
		s.overlays = append(s.overlays, overlay{src: mcpDst, dest: mcpSrc})
	default:
		return nil, fmt.Errorf("refusing project with a non-regular .mcp.json (symlinks are not followed): %s", mcpSrc)
	}

	// .git: protect .git/config and .git/hooks. If .git is absent, block the
	// whole .git path read-only so "git init" cannot plant hooks for later.
	gitSrc := filepath.Join(project, ".git")
	info, err = os.Lstat(gitSrc)
	switch {
	case os.IsNotExist(err):
		s.placeholders = append(s.placeholders, placeholder{path: gitSrc, dir: true})
		s.overlays = append(s.overlays, overlay{src: s.emptyDir, dest: gitSrc})
	case err != nil:
		return nil, err
	case info.IsDir():
		hooksSrc := filepath.Join(gitSrc, "hooks")
		hinfo, herr := os.Lstat(hooksSrc)
		switch {
		case os.IsNotExist(herr):
			s.placeholders = append(s.placeholders, placeholder{path: hooksSrc, dir: true})
			s.overlays = append(s.overlays, overlay{src: s.emptyDir, dest: hooksSrc})
		case herr != nil:
			return nil, herr
		case hinfo.IsDir():
			hooksDst := filepath.Join(stage, "snapshot-git-hooks")
			if err := copyTreeNoFollow(hooksSrc, hooksDst); err != nil {
				return nil, fmt.Errorf("snapshot .git/hooks: %w", err)
			}
			s.overlays = append(s.overlays, overlay{src: hooksDst, dest: hooksSrc})
		default:
			return nil, fmt.Errorf("refusing project with non-directory .git/hooks: %s", hooksSrc)
		}
		configSrc := filepath.Join(gitSrc, "config")
		cinfo, cerr := os.Lstat(configSrc)
		switch {
		case os.IsNotExist(cerr):
			s.placeholders = append(s.placeholders, placeholder{path: configSrc, dir: false})
			s.overlays = append(s.overlays, overlay{src: s.emptyFile, dest: configSrc})
		case cerr != nil:
			return nil, cerr
		case cinfo.Mode().IsRegular():
			configDst := filepath.Join(stage, "snapshot-git-config")
			if err := copyRegular(configSrc, configDst, 0o444); err != nil {
				return nil, fmt.Errorf("snapshot .git/config: %w", err)
			}
			s.overlays = append(s.overlays, overlay{src: configDst, dest: configSrc})
		default:
			return nil, fmt.Errorf("refusing project with non-regular .git/config: %s", configSrc)
		}
	case info.Mode().IsRegular():
		// Git worktree/submodule .git file: expose a read-only copy. Any hooks
		// or config in the external gitdir are not mounted inside the sandbox.
		gitCopy := filepath.Join(stage, "snapshot-git-file")
		if err := copyRegular(gitSrc, gitCopy, 0o444); err != nil {
			return nil, fmt.Errorf("snapshot .git file: %w", err)
		}
		s.overlays = append(s.overlays, overlay{src: gitCopy, dest: gitSrc})
	default:
		return nil, fmt.Errorf("refusing project with a symlink or special .git: %s", gitSrc)
	}
	return s, nil
}

// cleanupPlaceholders removes bind-mount points that bwrap created for paths
// that did not exist before launch. It removes only empty directories and
// zero-byte regular files, so it cannot erase unrelated user content.
func cleanupPlaceholders(s *sandboxStage) {
	if s == nil {
		return
	}
	for _, p := range s.placeholders {
		info, err := os.Lstat(p.path)
		if err != nil {
			continue
		}
		if p.dir && info.IsDir() {
			_ = os.Remove(p.path) // fails harmlessly if a concurrent outsider added files
		} else if !p.dir && info.Mode().IsRegular() && info.Size() == 0 {
			_ = os.Remove(p.path)
		}
	}
}

func writeSyntheticEtc(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := map[string]string{
		"passwd":        "root:x:0:0:root:/home/agent:/bin/bash\nagent:x:1000:1000:Agent:/home/agent:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
		"group":         "root:x:0:\nagent:x:1000:\nnogroup:x:65534:\n",
		"hosts":         "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n",
		"nsswitch.conf": "passwd: files\ngroup: files\nhosts: files\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o444); err != nil {
			return err
		}
	}
	return nil
}

func copyRegular(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Chmod(dst, mode)
}

// copyTreeNoFollow copies a directory tree into a read-only snapshot. Symlinks
// are copied as symlinks (their targets are never opened). Socket/device/FIFO
// entries are refused.
func copyTreeNoFollow(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch {
	case info.IsDir():
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyTreeNoFollow(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())); err != nil {
				return err
			}
		}
		return os.Chmod(dst, 0o555)
	case info.Mode().IsRegular():
		mode := os.FileMode(0o444)
		if info.Mode().Perm()&0o111 != 0 {
			mode = 0o555
		}
		return copyRegular(src, dst, mode)
	case info.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	default:
		return fmt.Errorf("unsupported special file in protected metadata: %s", src)
	}
}
