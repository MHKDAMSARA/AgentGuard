// Package event writes the append-only, outside-sandbox JSONL audit log.
package event

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Event is one audit record. Do not add request bodies, command text, file
// contents, secrets, or URLs with query strings to these fields.
type Event struct {
	Time     string `json:"time"`
	Type     string `json:"type"`
	Target   string `json:"target"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// New constructs a timestamped event in UTC.
func New(kind, target, decision, reason string) Event {
	return Event{
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
		Type:     kind,
		Target:   target,
		Decision: decision,
		Reason:   reason,
	}
}

// SafeTarget makes attacker-controlled target strings safe for a one-line
// terminal/log display and limits their length.
func SafeTarget(s string) string {
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// Logger is a concurrency-safe JSONL appender.
type Logger struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// Open creates parent directories (0700) and opens the log for append.
func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log %s: %w", path, err)
	}
	return &Logger{file: f, path: path}, nil
}

// Record writes one JSON object and syncs it before returning.
func (l *Logger) Record(ev Event) error {
	ev.Target = SafeTarget(ev.Target)
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return errors.New("log is closed")
	}
	if _, err := l.file.Write(line); err != nil {
		return err
	}
	return l.file.Sync()
}

// Close closes the log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// ReadLast reads at most n complete valid records from the end of a JSONL log.
// Malformed lines (for example a torn final write) are ignored.
func ReadLast(path string, n int) ([]Event, error) {
	if n <= 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	// Scan the whole file for a small demo log. Keep a ring of the last n.
	ring := make([]Event, n)
	count := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		if ev.Time == "" || ev.Type == "" || ev.Target == "" || ev.Decision == "" {
			continue
		}
		ring[count%n] = ev
		count++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	total := count
	if total > n {
		total = n
	}
	out := make([]Event, 0, total)
	start := count - total
	for i := start; i < count; i++ {
		out = append(out, ring[i%n])
	}
	return out, nil
}

// DisplayTime turns the logged UTC timestamp into local time for humans.
func DisplayTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04:05")
}
