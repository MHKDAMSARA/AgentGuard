package hook

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentguard/internal/event"
)

const (
	SandboxHome    = "/home/agent"
	BinaryPath     = "/opt/agentguard/agentguard"
	HookSocketPath = "/run/agentguard/hook.sock"
)

type Report struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

type hookInput struct {
	Cwd       string `json:"cwd"`
	ToolName  string `json:"tool_name"`
	ToolInput struct {
		FilePath     string `json:"file_path"`
		NotebookPath string `json:"notebook_path"`
		Path         string `json:"path"`
		Command      string `json:"command"`
	} `json:"tool_input"`
}

func Analyze(raw []byte, realHome, project string) (Report, bool) {
	var in hookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return Report{}, false
	}
	realHome = cleanAbs(realHome)
	project = cleanAbs(project)
	if project == "" {
		project = cleanAbs(in.Cwd)
	}

	if strings.EqualFold(in.ToolName, "Bash") && in.ToolInput.Command != "" {
		return analyzeCommand(in.ToolInput.Command, realHome)
	}
	for _, p := range []string{in.ToolInput.FilePath, in.ToolInput.NotebookPath, in.ToolInput.Path} {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "~/") {
			p = filepath.Join(realHome, strings.TrimPrefix(p, "~/"))
		} else if p == "~" {
			p = realHome
		} else if !filepath.IsAbs(p) {
			base := cleanAbs(in.Cwd)
			if base == "" {
				base = project
			}
			p = filepath.Join(base, p)
		}
		p = filepath.Clean(p)
		if isSensitivePath(p, realHome, project) {
			return Report{
				Target: event.SafeTarget(p),
				Reason: "PreToolUse requested a path in a protected location (OS hides it; hook is heuristic)",
			}, true
		}
	}
	return Report{}, false
}

func cleanAbs(p string) string {
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

func within(child, parent string) bool {
	if parent == "" {
		return false
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func isSensitivePath(p, realHome, project string) bool {
	if within(p, project) || within(p, SandboxHome) {
		return false
	}
	if realHome != "" && realHome != "/" && within(p, realHome) {
		return true
	}
	if within(p, "/tmp") || within(p, "/usr") {
		return false
	}
	if p == "/root" || strings.HasPrefix(p, "/root/") {
		return true
	}
	markers := []string{
		"/.ssh/", "/.aws/", "/.gnupg/", "/.kube/", "/.docker/", "/.password-store/",
		"/.config/agentguard/", "/.local/state/agentguard/", "/.netrc",
		"/.git-credentials",
	}
	for _, marker := range markers {
		if strings.Contains(p, marker) {
			return true
		}
	}
	switch p {
	case "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/proc/1/environ",
		"/var/run/docker.sock", "/run/docker.sock", "/run/dbus/system_bus_socket":
		return true
	}
	if strings.HasPrefix(p, "/run/user/") {
		return true
	}
	return false
}

func analyzeCommand(command, realHome string) (Report, bool) {
	markers := []string{
		"~/.ssh", "/.ssh/", "~/.aws", "/.aws/credentials", "/.gnupg", "/.kube/config",
		"/.docker/config.json", "~/.config/agentguard", "/.config/agentguard/",
		"~/.local/state/agentguard", "/.local/state/agentguard/",
		"agentguard/policy.yaml", "agentguard/events.jsonl",
		"/etc/shadow", "/etc/gshadow", "/root/", "/.netrc", "/.git-credentials",
		"/.password-store/", "docker.sock", "dbus/system_bus_socket",
	}
	for _, marker := range markers {
		if strings.Contains(command, marker) {
			return Report{
				Target: event.SafeTarget(marker),
				Reason: "Bash command mentions a sensitive path (OS blocks any real access; hook is heuristic)",
			}, true
		}
	}
	if realHome != "" && realHome != "/" && strings.Contains(command, realHome) {
		return Report{
			Target: event.SafeTarget(realHome + "/..."),
			Reason: "Bash command mentions the real home path (OS hides it; hook is heuristic)",
		}, true
	}
	return Report{}, false
}

func Client(socketPath string, r io.Reader) {
	if socketPath == "" {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r, 256*1024))
	if err != nil {
		return
	}
	report, ok := Analyze(raw, os.Getenv("AGENTGUARD_REAL_HOME"), os.Getenv("AGENTGUARD_PROJECT"))
	if !ok {
		return
	}
	payload, err := json.Marshal(report)
	if err != nil {
		return
	}
	conn, err := net.DialTimeout("unix", socketPath, 300*time.Millisecond)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = conn.Write(append(payload, '\n'))
}

type Server struct {
	record func(target, reason string)

	mu     sync.Mutex
	closed bool
	ln     net.Listener
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func NewServer(ln net.Listener, record func(target, reason string)) *Server {
	return &Server{ln: ln, record: record, conns: make(map[net.Conn]struct{})}
}

func (s *Server) Serve() error {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			conn.Close()
			return nil
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				c.Close()
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
			}()
			s.handle(c)
		}(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := io.ReadAll(io.LimitReader(conn, 64*1024))
	if err != nil || len(raw) == 0 {
		return
	}
	var report Report
	if err := json.Unmarshal(firstLine(raw), &report); err != nil {
		return
	}
	target := event.SafeTarget(strings.TrimSpace(report.Target))
	reason := event.SafeTarget(strings.TrimSpace(report.Reason))
	if target == "" || reason == "" {
		return
	}
	s.record(target, reason)
}

func firstLine(b []byte) []byte {
	if i := strings.IndexByte(string(b), '\n'); i >= 0 {
		return b[:i]
	}
	return b
}

func (s *Server) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		_ = s.ln.Close()
		for c := range s.conns {
			_ = c.Close()
		}
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

func ManagedSettings() []byte {
	type handler struct {
		Type      string   `json:"type"`
		Command   string   `json:"command"`
		Args      []string `json:"args"`
		Timeout   int      `json:"timeout"`
		OnFailure string   `json:"onFailure"`
	}
	type group struct {
		Matcher string    `json:"matcher"`
		Hooks   []handler `json:"hooks"`
	}
	settings := struct {
		Hooks map[string][]group `json:"hooks"`
	}{
		Hooks: map[string][]group{
			"PreToolUse": {{
				Matcher: "Read|Write|Edit|MultiEdit|NotebookEdit|Glob|Grep|Bash",
				Hooks: []handler{{
					Type:      "command",
					Command:   BinaryPath,
					Args:      []string{"_hook"},
					Timeout:   3,
					OnFailure: "continue",
				}},
			}},
		},
	}
	out, _ := json.MarshalIndent(settings, "", "  ")
	return append(out, '\n')
}
