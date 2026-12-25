package launcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentguard/internal/defaults"
	"agentguard/internal/policy"
)

func testPaths(t *testing.T) (Paths, string) {
	t.Helper()
	base := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}
	home := filepath.Join(base, "home")
	p := Paths{
		Home:        home,
		ConfigDir:   filepath.Join(home, ".config", "agentguard"),
		PolicyFile:  filepath.Join(home, ".config", "agentguard", "policy.yaml"),
		StateDir:    filepath.Join(home, ".local", "state", "agentguard"),
		LogFile:     filepath.Join(home, ".local", "state", "agentguard", "events.jsonl"),
		SandboxHome: filepath.Join(home, ".local", "state", "agentguard", "home"),
	}
	for _, dir := range []string{home, filepath.Join(home, "project"), p.ConfigDir, p.StateDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return p, base
}

func TestValidateProjectAcceptsNormalProjectUnderHome(t *testing.T) {
	p, _ := testPaths(t)
	project := filepath.Join(p.Home, "project")
	got, err := ValidateProject(project, p)
	if err != nil {
		t.Fatal(err)
	}
	if got != project {
		t.Fatalf("ValidateProject = %q, want %q", got, project)
	}
}

func TestValidateProjectRefusesDangerousOrOverlappingFolders(t *testing.T) {
	p, base := testPaths(t)
	if err := os.MkdirAll(filepath.Join(p.Home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p.Home, ".aws", "project"), 0o700); err != nil {
		t.Fatal(err)
	}
	bad := []string{
		"/",
		p.Home,
		base, // parent of home
		p.ConfigDir,
		filepath.Dir(p.ConfigDir), // ~/.config contains policy dir
		p.StateDir,
		filepath.Dir(p.StateDir), // ~/.local/state contains AgentGuard state
		filepath.Join(p.Home, ".ssh"),
		filepath.Join(p.Home, ".aws", "project"),
		"/etc",
		"/etc/claude-code",
		"/tmp",
		"/run",
		"/home/agent",
		"/opt/agentguard",
	}
	for _, project := range bad {
		if _, err := ValidateProject(project, p); err == nil {
			t.Errorf("ValidateProject(%q) succeeded; want refusal", project)
		}
	}
	if _, err := ValidateProject(filepath.Join(p.Home, "does-not-exist"), p); err == nil {
		t.Error("missing project directory should be refused")
	}
}

func TestValidateProjectResolvesSymlink(t *testing.T) {
	p, base := testPaths(t)
	link := filepath.Join(base, "link-to-project")
	if err := os.Symlink(filepath.Join(p.Home, "project"), link); err != nil {
		t.Fatal(err)
	}
	got, err := ValidateProject(link, p)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(p.Home, "project")
	if got != want {
		t.Fatalf("ValidateProject(symlink) = %q, want %q", got, want)
	}
}

func TestInitPolicyInstallsStarterAndNeverOverwrites(t *testing.T) {
	p, _ := testPaths(t)
	path, err := InitPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	if path != p.PolicyFile {
		t.Fatalf("path = %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(defaults.PolicyYAML) {
		t.Fatal("installed policy differs from embedded starter")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("policy mode = %o, want 600", info.Mode().Perm())
	}
	cfg, err := policy.Load(path)
	if err != nil {
		t.Fatalf("starter policy does not validate: %v", err)
	}
	if !cfg.Match("api.anthropic.com") || !cfg.Match("x.hcaptcha.com") || !cfg.Match("123-review.googlesource.com") {
		t.Fatal("starter policy is missing documented hosts")
	}
	if cfg.Match("evil.example") {
		t.Fatal("starter policy allows an undocumented host")
	}
	if err := os.WriteFile(path, []byte("custom policy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InitPolicy(p); err == nil {
		t.Fatal("second InitPolicy should refuse to overwrite")
	}
	if got, _ := os.ReadFile(path); string(got) != "custom policy\n" {
		t.Fatalf("existing policy changed: %q", got)
	}
}

func TestSandboxEnvIsAllowlistOnly(t *testing.T) {
	p, _ := testPaths(t)
	t.Setenv("FAKE_HOST_SECRET", "must-not-pass")
	t.Setenv("ANTHROPIC_API_KEY", "must-not-pass")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/must-not-pass.sock")
	t.Setenv("DISPLAY", ":99")
	t.Setenv("NO_PROXY", "*") // must not leak a bypass into the sandbox
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("TERM", "xterm-256color")
	pairs := sandboxEnv(p, filepath.Join(p.Home, "project"))
	got := map[string]string{}
	for _, pair := range pairs {
		got[pair[0]] = pair[1]
	}
	if got["HOME"] != "/home/agent" || got["HTTP_PROXY"] == "" || got["HTTPS_PROXY"] == "" {
		t.Fatalf("base sandbox env missing: %+v", got)
	}
	if got["NO_PROXY"] != "" || got["no_proxy"] != "" {
		t.Fatalf("NO_PROXY must be empty, got %q", got["NO_PROXY"])
	}
	for _, forbidden := range []string{"FAKE_HOST_SECRET", "ANTHROPIC_API_KEY", "SSH_AUTH_SOCK", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS"} {
		if _, ok := got[forbidden]; ok {
			t.Errorf("forbidden variable %s passed into sandbox", forbidden)
		}
	}
	if got["AGENTGUARD_REAL_HOME"] != p.Home {
		t.Errorf("hook real-home hint = %q", got["AGENTGUARD_REAL_HOME"])
	}
	wantAllowed := map[string]bool{
		"HOME": true, "USER": true, "LOGNAME": true, "SHELL": true, "PATH": true, "TMPDIR": true,
		"XDG_CONFIG_HOME": true, "XDG_CACHE_HOME": true, "XDG_STATE_HOME": true, "XDG_DATA_HOME": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "http_proxy": true, "https_proxy": true,
		"NO_PROXY": true, "no_proxy": true, "AGENTGUARD_HOOK_SOCKET": true,
		"AGENTGUARD_REAL_HOME": true, "AGENTGUARD_PROJECT": true,
		"TERM": true, "COLORTERM": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true, "TZ": true,
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": true, "DISABLE_TELEMETRY": true, "DISABLE_ERROR_REPORTING": true,
	}
	for name := range got {
		if !wantAllowed[name] {
			t.Errorf("unexpected variable passed into sandbox: %s", name)
		}
	}
}

func TestUsernsHintExplainsNarrowAppArmorFix(t *testing.T) {
	hint := usernsHint("bwrap: setting up uid map: Permission denied", true)
	for _, want := range []string{"AppArmor", "userns,", "/usr/bin/bwrap", "Do not disable AppArmor globally", "apparmor_restrict_unprivileged_userns=1"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint missing %q: %s", want, hint)
		}
	}
	if strings.Contains(usernsHint("x", false), "=1 is set") {
		t.Error("hint claims the sysctl is set when it is not")
	}
}

func TestResolveCommandStagesHomeBinaryButNotSystemBinary(t *testing.T) {
	p, base := testPaths(t)
	project := filepath.Join(p.Home, "project")
	homeTool := filepath.Join(p.Home, "tool")
	if err := os.WriteFile(homeTool, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	spec, err := resolveCommand([]string{homeTool, "arg"}, project)
	if err != nil {
		t.Fatal(err)
	}
	if !spec.copyToOpt || !strings.HasPrefix(spec.inside, "/opt/agentguard/bin/") {
		t.Fatalf("home binary spec = %+v", spec)
	}
	if len(spec.args) != 1 || spec.args[0] != "arg" {
		t.Fatalf("args = %v", spec.args)
	}
	_ = base
	// /usr/bin/env is a normal system executable and is already present in the
	// read-only /usr mount; it must not be copied.
	systemTool := "/usr/bin/env"
	if _, err := os.Stat(systemTool); err != nil {
		t.Skip("/usr/bin/env is not available")
	}
	spec, err = resolveCommand([]string{systemTool}, project)
	if err != nil {
		t.Fatal(err)
	}
	if spec.copyToOpt || spec.inside != "/usr/bin/env" {
		t.Fatalf("system binary spec = %+v", spec)
	}
}
