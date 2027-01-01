package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"agentguard/internal/hook"
)

const (
	sandboxProxySocket = "/run/agentguard/proxy.sock"
	sandboxHookSocket  = "/run/agentguard/hook.sock"
	sandboxListen      = "127.0.0.1:3128"
)

func resolveCommand(args []string, project string) (commandSpec, error) {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return commandSpec{}, errors.New("no command supplied (usage: agentguard run --project DIR -- COMMAND [ARGS...])")
	}
	found, err := exec.LookPath(args[0])
	if err != nil {
		return commandSpec{}, fmt.Errorf("command %q not found in host PATH: %w", args[0], err)
	}
	abs, err := filepath.Abs(found)
	if err != nil {
		return commandSpec{}, err
	}
	exe, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return commandSpec{}, fmt.Errorf("resolve command %q: %w", args[0], err)
	}
	exe = filepath.Clean(exe)
	info, err := os.Stat(exe)
	if err != nil {
		return commandSpec{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return commandSpec{}, fmt.Errorf("command %q is not an executable regular file (%s)", args[0], exe)
	}
	spec := commandSpec{hostPath: exe, args: append([]string(nil), args[1:]...)}
	if within(exe, "/usr") || within(exe, project) {
		spec.inside = exe
	} else {
		spec.copyToOpt = true
		spec.inside = filepath.Join("/opt/agentguard/bin", filepath.Base(exe))
	}
	return spec, nil
}

func buildBwrapArgs(paths Paths, project, socketsDir string, stage *sandboxStage, cmd commandSpec) []string {
	args := []string{
		"--die-with-parent",
		"--new-session",
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-net",
		"--unshare-uts",
		"--cap-drop", "ALL",
		"--clearenv",
		"--hostname", "agentguard",
	}
	add := func(items ...string) { args = append(args, items...) }

	if dirExists("/usr") {
		add("--ro-bind", "/usr", "/usr")
	}
	for _, p := range []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"} {
		info, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(p); err == nil {
				add("--symlink", target, p)
			}
		} else if info.IsDir() {
			add("--ro-bind", p, p)
		}
	}
	add("--proc", "/proc")
	add("--dev", "/dev")
	add("--dir", "/tmp")
	add("--chmod", "1777", "/tmp")
	add("--dir", "/dev/shm")
	add("--chmod", "1777", "/dev/shm")

	add("--dir", "/etc")
	for _, name := range []string{"passwd", "group", "hosts", "nsswitch.conf"} {
		add("--ro-bind", filepath.Join(stage.etcDir, name), "/etc/"+name)
	}
	for _, rel := range []string{
		"ssl/certs", "ssl/openssl.cnf", "ca-certificates", "alternatives",
		"ld.so.cache", "ld.so.conf", "ld.so.conf.d", "localtime", "timezone",
		"protocols", "services", "mime.types", "inputrc", "bash.bashrc",
		"profile", "profile.d", "terminfo", "host.conf", "gai.conf",
	} {
		src := filepath.Join("/etc", rel)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		if real, err := filepath.EvalSymlinks(src); err == nil {
			src = real
		}
		add("--ro-bind", src, filepath.Join("/etc", rel))
	}
	add("--dir", "/etc/claude-code")
	add("--ro-bind", stage.settings, "/etc/claude-code/managed-settings.json")

	add("--dir", "/opt")
	add("--dir", "/opt/agentguard")
	add("--dir", "/opt/agentguard/bin")
	add("--ro-bind", stage.agentguard, hook.BinaryPath)
	if cmd.copyToOpt {
		add("--ro-bind", stage.commandCopy, cmd.inside)
	}
	add("--ro-bind", socketsDir, "/run/agentguard")

	add("--bind", project, project)
	for _, ov := range stage.overlays {
		add("--ro-bind", ov.src, ov.dest)
	}

	add("--bind", paths.SandboxHome, hook.SandboxHome)

	for _, pair := range sandboxEnv(paths, project) {
		add("--setenv", pair[0], pair[1])
	}
	add("--chdir", project)
	add("--", hook.BinaryPath, "_inside", "--socket", sandboxProxySocket, "--listen", sandboxListen, "--", cmd.inside)
	add(cmd.args...)
	return args
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func sandboxEnv(paths Paths, project string) [][2]string {
	pairs := [][2]string{
		{"HOME", hook.SandboxHome},
		{"USER", "agent"},
		{"LOGNAME", "agent"},
		{"SHELL", "/bin/bash"},
		{"PATH", "/opt/agentguard/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin"},
		{"TMPDIR", "/tmp"},
		{"XDG_CONFIG_HOME", hook.SandboxHome + "/.config"},
		{"XDG_CACHE_HOME", hook.SandboxHome + "/.cache"},
		{"XDG_STATE_HOME", hook.SandboxHome + "/.local/state"},
		{"XDG_DATA_HOME", hook.SandboxHome + "/.local/share"},
		{"HTTP_PROXY", "http://" + sandboxListen},
		{"HTTPS_PROXY", "http://" + sandboxListen},
		{"http_proxy", "http://" + sandboxListen},
		{"https_proxy", "http://" + sandboxListen},
		{"NO_PROXY", ""},
		{"no_proxy", ""},
		{"AGENTGUARD_HOOK_SOCKET", sandboxHookSocket},
		{"AGENTGUARD_REAL_HOME", paths.Home},
		{"AGENTGUARD_PROJECT", project},
	}
	for _, name := range []string{"TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"} {
		if v, ok := os.LookupEnv(name); ok && v != "" {
			pairs = append(pairs, [2]string{name, v})
		}
	}
	for _, name := range []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING"} {
		if v, ok := os.LookupEnv(name); ok && v != "" {
			pairs = append(pairs, [2]string{name, v})
		}
	}
	return pairs
}

func usernsRestricted() bool {
	b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func usernsHint(detail string, restricted bool) string {
	state := "the AppArmor restriction sysctl is not set to 1"
	if restricted {
		state = "kernel.apparmor_restrict_unprivileged_userns=1 is set"
	}
	return fmt.Sprintf(
		"bubblewrap could not create its namespaces; AgentGuard will not run the agent unprotected (%s). "+
			"On Ubuntu 24.04+ this is commonly AppArmor restricting unprivileged user namespaces. "+
			"Narrowest fix: add an AppArmor profile for /usr/bin/bwrap that grants only the 'userns,' permission, "+
			"then reload that one profile (see README Troubleshooting). Do not disable AppArmor globally or set "+
			"kernel.apparmor_restrict_unprivileged_userns=0. bwrap said: %s",
		state, strings.TrimSpace(detail))
}

func probeBwrap(bwrap string) error {
	ctx, cancel := contextWithTimeout(10 * time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bwrap,
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-net",
		"--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--", "/bin/true")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(out))
	if detail == "" {
		detail = err.Error()
	}
	low := strings.ToLower(detail)
	looksNamespace := strings.Contains(low, "uid map") || strings.Contains(low, "namespace") ||
		strings.Contains(low, "operation not permitted") || strings.Contains(low, "rtm_newaddr") ||
		strings.Contains(low, "permission denied")
	if looksNamespace {
		return errors.New(usernsHint(detail, usernsRestricted()))
	}
	return fmt.Errorf("bubblewrap probe failed; refusing to run the agent unprotected: %s", detail)
}

func findBwrap() (string, error) {
	p, err := exec.LookPath("bwrap")
	if err != nil {
		return "", errors.New("bubblewrap (bwrap) was not found in PATH. Install it first (Ubuntu: sudo apt install bubblewrap)")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return abs, nil
}

func notifyCommand() string {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return ""
	}
	p, err := exec.LookPath("notify-send")
	if err != nil {
		return ""
	}
	return p
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
