package alert

import (
	"bytes"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"agentguard/internal/event"
)

func TestManagerGroupsRepeatedDenials(t *testing.T) {
	var out lockedBuffer
	m := New(&out, 20*time.Millisecond, "")
	deny := event.New("network", "evil.test:443", "deny", "host not in allow_hosts")
	m.Observe(deny)
	m.Observe(deny)
	m.Observe(deny)
	m.Observe(event.New("network", "second.test:443", "deny", "raw IP"))
	m.Observe(event.New("network", "good.test:443", "allow", "allowed"))

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "second.test:443") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	m.Close()
	text := out.String()
	if count := strings.Count(text, "evil.test:443"); count != 1 {
		t.Fatalf("grouped target appeared %d times, want 1:\n%s", count, text)
	}
	if !strings.Contains(text, "evil.test:443") || !strings.Contains(text, "x3") {
		t.Fatalf("group did not include count:\n%s", text)
	}
	if !strings.Contains(text, "second.test:443") {
		t.Fatalf("second denial missing:\n%s", text)
	}
	if strings.Contains(text, "good.test:443") {
		t.Fatalf("allow decision should not alert:\n%s", text)
	}
}

func TestManagerCloseFlushesPendingAndCloseIsIdempotent(t *testing.T) {
	var out lockedBuffer
	m := New(&out, time.Hour, "")
	m.Observe(event.New("hook", "/home/kemal/.ssh/id_rsa", "alert", "heuristic"))
	m.Close()
	m.Close()
	if text := out.String(); !strings.Contains(text, "/home/kemal/.ssh/id_rsa") {
		t.Fatalf("Close did not flush pending alert:\n%s", text)
	}
}

func TestManagerFallsBackToTerminalIfNotifierFails(t *testing.T) {
	notify := "/bin/false"
	if _, err := exec.LookPath(notify); err != nil {
		t.Skip("/bin/false is not available on this platform")
	}
	var out lockedBuffer
	m := New(&out, 10*time.Millisecond, notify)
	m.Observe(event.New("network", "evil.test:443", "deny", "not allowlisted"))
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && out.Len() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	m.Close()
	if !strings.Contains(out.String(), "evil.test:443") {
		t.Fatalf("failed notifier did not fall back to terminal:\n%s", out.String())
	}
}

// lockedBuffer lets the test read output concurrently with the manager's
// timer callback without a data race.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedBuffer) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Len()
}
