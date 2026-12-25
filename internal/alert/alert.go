// Package alert groups denial events and shows them as a desktop notification
// or a terminal line. It never includes request bodies, commands, or file data.
package alert

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"agentguard/internal/event"
)

type group struct {
	ev    event.Event
	count int
}

// Manager groups duplicate alerts inside a short window. It is safe for
// concurrent use by the proxy and the hook listener.
type Manager struct {
	mu      sync.Mutex
	window  time.Duration
	waiting map[string]*group
	timer   *time.Timer
	closed  bool

	out       io.Writer
	notifyCmd string
}

// New creates a manager. notifyCmd is an optional path to notify-send; if it
// is empty, alerts are printed to out.
func New(out io.Writer, window time.Duration, notifyCmd string) *Manager {
	if window <= 0 {
		window = 300 * time.Millisecond
	}
	return &Manager{
		window:    window,
		waiting:   make(map[string]*group),
		out:       out,
		notifyCmd: notifyCmd,
	}
}

// Observe queues a denial/alert event. "allow" events and ordinary logs are
// ignored. Blocks are not delayed while the grouping window runs.
func (m *Manager) Observe(ev event.Event) {
	if ev.Decision != "deny" && ev.Decision != "alert" {
		return
	}
	key := ev.Type + "\x00" + ev.Target + "\x00" + ev.Decision + "\x00" + ev.Reason
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if g := m.waiting[key]; g != nil {
		g.count++
		return
	}
	m.waiting[key] = &group{ev: ev, count: 1}
	if m.timer == nil {
		m.timer = time.AfterFunc(m.window, m.flush)
	}
}

// Close flushes anything pending and prevents future notifications.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.mu.Unlock()
	m.send(m.take())
}

func (m *Manager) flush() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.timer = nil
	groups := m.takeLocked()
	m.mu.Unlock()
	m.send(groups)
}

func (m *Manager) take() []*group {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.takeLocked()
}

func (m *Manager) takeLocked() []*group {
	if len(m.waiting) == 0 {
		return nil
	}
	out := make([]*group, 0, len(m.waiting))
	for _, g := range m.waiting {
		out = append(out, g)
	}
	m.waiting = make(map[string]*group)
	return out
}

func (m *Manager) send(groups []*group) {
	if len(groups) == 0 {
		return
	}
	var summary, detail strings.Builder
	for _, g := range groups {
		line := fmt.Sprintf("%s %s: %s (%s)", strings.ToUpper(g.ev.Type), g.ev.Target, g.ev.Reason, g.ev.Decision)
		if g.count > 1 {
			line += fmt.Sprintf(" x%d", g.count)
		}
		summary.WriteString(line + "\n")
		detail.WriteString(line + "\n")
	}
	if m.notifyCmd != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, m.notifyCmd, "--app-name=agentguard", "agentguard blocked activity", strings.TrimSpace(summary.String()))
		if err := cmd.Run(); err == nil {
			return
		}
	}
	if m.out != nil {
		for _, line := range strings.Split(strings.TrimSpace(detail.String()), "\n") {
			fmt.Fprintln(m.out, "[agentguard] ALERT:", line)
		}
	}
}
