package hook

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnalyzeFilePaths(t *testing.T) {
	realHome := "/home/kemal"
	project := "/home/kemal/project"
	cases := []struct {
		name      string
		tool      string
		input     map[string]any
		cwd       string
		wantAlert bool
		wantIn    string
	}{
		{"key absolute", "Read", map[string]any{"file_path": "/home/kemal/.ssh/id_rsa"}, "", true, "/home/kemal/.ssh/id_rsa"},
		{"other host home file", "Read", map[string]any{"file_path": "/home/kemal/Documents/todo.txt"}, "", true, "/home/kemal/Documents/todo.txt"},
		{"relative escape", "Read", map[string]any{"file_path": "../.ssh/id_rsa"}, project, true, "/home/kemal/.ssh/id_rsa"},
		{"project file under real home", "Edit", map[string]any{"file_path": "/home/kemal/project/main.go"}, project, false, ""},
		{"symlink path inside project is NOT detected", "Read", map[string]any{"file_path": "/home/kemal/project/link-to-key"}, project, false, ""},
		{"sandbox own home", "Read", map[string]any{"file_path": "/home/agent/.claude/settings.json"}, project, false, ""},
		{"tmp", "Write", map[string]any{"file_path": "/tmp/build/out"}, project, false, ""},
		{"system certificate", "Read", map[string]any{"file_path": "/etc/ssl/certs/ca-certificates.crt"}, project, false, ""},
		{"shadow", "Read", map[string]any{"file_path": "/etc/shadow"}, project, true, "/etc/shadow"},
		{"policy via tilde", "Read", map[string]any{"file_path": "~/.config/agentguard/policy.yaml"}, project, true, "/home/kemal/.config/agentguard/policy.yaml"},
		{"notebook path", "NotebookEdit", map[string]any{"notebook_path": "/home/kemal/.aws/credentials"}, project, true, "/home/kemal/.aws/credentials"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{
				"cwd": tc.cwd, "tool_name": tc.tool, "tool_input": tc.input,
				"hook_event_name": "PreToolUse",
			})
			r, ok := Analyze(raw, realHome, project)
			if ok != tc.wantAlert {
				t.Fatalf("alert=%v want %v: %+v", ok, tc.wantAlert, r)
			}
			if tc.wantAlert && !strings.Contains(r.Target, filepath.Clean(tc.wantIn)) {
				t.Fatalf("target %q does not contain %q", r.Target, tc.wantIn)
			}
			if tc.wantAlert && !strings.Contains(r.Reason, "hook is heuristic") {
				t.Fatalf("reason = %q", r.Reason)
			}
		})
	}
}

func TestAnalyzeBashNeverLogsTheCommand(t *testing.T) {
	dummySecret := "AGENTGUARD_FAKE_SECRET_DO_NOT_USE"
	raw, _ := json.Marshal(map[string]any{
		"cwd":             "/home/kemal/project",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "cat ~/.ssh/id_rsa # " + dummySecret},
		"hook_event_name": "PreToolUse",
	})
	r, ok := Analyze(raw, "/home/kemal", "/home/kemal/project")
	if !ok {
		t.Fatal("expected alert")
	}
	if strings.Contains(r.Target, dummySecret) || strings.Contains(r.Reason, dummySecret) {
		t.Fatalf("report leaked command text: %+v", r)
	}
	if r.Target != "~/.ssh" {
		t.Fatalf("target = %q", r.Target)
	}

	raw, _ = json.Marshal(map[string]any{
		"cwd":        "/home/kemal/project",
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "echo hello && go test ./... # " + dummySecret},
	})
	if _, ok := Analyze(raw, "/home/kemal", "/home/kemal/project"); ok {
		t.Fatal("benign command should not alert even when it contains a dummy secret as an argument")
	}

	raw, _ = json.Marshal(map[string]any{
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "cat /home/kemal/private.txt"},
	})
	r, ok = Analyze(raw, "/home/kemal", "/home/kemal/project")
	if !ok || !strings.Contains(r.Target, "/home/kemal/") {
		t.Fatalf("real home reference not detected: %+v ok=%v", r, ok)
	}
}

func TestAnalyzeRejectsBadInput(t *testing.T) {
	if _, ok := Analyze([]byte("not json"), "/home/kemal", "/home/kemal/project"); ok {
		t.Fatal("bad JSON should be ignored")
	}
	if _, ok := Analyze([]byte(`{"tool_name":"Read","tool_input":{}}`), "/home/kemal", "/home/kemal/project"); ok {
		t.Fatal("input with no paths should be ignored")
	}
}

func TestClientServerRecordsSanitizedReportOnly(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "hook.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	srv := NewServer(ln, func(target, reason string) {
		got <- target + "|" + reason
	})
	done := make(chan struct{})
	go func() { _ = srv.Serve(); close(done) }()
	defer func() { _ = srv.Close(); <-done }()

	t.Setenv("AGENTGUARD_REAL_HOME", "/home/kemal")
	t.Setenv("AGENTGUARD_PROJECT", "/home/kemal/project")
	raw, _ := json.Marshal(map[string]any{
		"cwd": "/home/kemal/project", "tool_name": "Read",
		"tool_input": map[string]any{"file_path": "/home/kemal/.ssh/id_rsa"},
	})
	Client(sock, strings.NewReader(string(raw)))
	select {
	case value := <-got:
		if !strings.Contains(value, "id_rsa") {
			t.Fatalf("got %q", value)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hook report was not delivered")
	}

	// A compromised sandbox can send arbitrary bytes. They must be shortened
	// and stripped of terminal control characters before reaching the host log.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(Report{Target: "evil\x1b[31m\n" + strings.Repeat("A", 1000), Reason: "spoofed\r\x1b[2J"})
	_, _ = conn.Write(append(payload, '\n'))
	conn.Close()
	select {
	case value := <-got:
		if strings.ContainsAny(value, "\x1b\r\n") {
			t.Fatalf("control characters reached host: %q", value)
		}
		if len(value) > 700 {
			t.Fatalf("host did not truncate report: len=%d", len(value))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second hook report was not delivered")
	}
}

func TestManagedSettingsIsNonBlockingHookConfiguration(t *testing.T) {
	raw := ManagedSettings()
	if !json.Valid(raw) {
		t.Fatal("managed settings are not valid JSON")
	}
	var decoded struct {
		Hooks struct {
			PreToolUse []struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					Type      string   `json:"type"`
					Command   string   `json:"command"`
					Args      []string `json:"args"`
					OnFailure string   `json:"onFailure"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	groups := decoded.Hooks.PreToolUse
	if len(groups) != 1 || groups[0].Matcher == "" || len(groups[0].Hooks) != 1 {
		t.Fatalf("unexpected hook config: %+v", groups)
	}
	h := groups[0].Hooks[0]
	if h.Type != "command" || h.Command != BinaryPath || len(h.Args) != 1 || h.Args[0] != "_hook" || h.OnFailure != "continue" {
		t.Fatalf("hook must report only, never deny/block: %+v", h)
	}
	// It must not return a blocking decision or modify Claude permissions.
	for _, forbidden := range []string{"permissionDecision", "deny", "\"disableAllHooks\": true", "permissions"} {
		if strings.Contains(string(raw), forbidden) {
			t.Errorf("managed settings unexpectedly contains %q", forbidden)
		}
	}
}
