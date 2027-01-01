package event

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoggerWritesJSONLinesAndReadLastPreservesOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "events.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"first.test:443", "evil.test:443\nINJECTED", "third.test:443"} {
		if err := l.Record(New("network", target, "deny", "test reason")); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("log has %d lines, want 3:\n%s", len(lines), data)
	}
	for _, line := range lines {
		var decoded map[string]any
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("invalid JSON line %q: %v", line, err)
		}
		for _, key := range []string{"time", "type", "target", "decision", "reason"} {
			if _, ok := decoded[key]; !ok {
				t.Errorf("missing field %q in %s", key, line)
			}
		}
		if len(decoded) != 5 {
			t.Errorf("unexpected extra fields in log line: %s", line)
		}
	}
	if strings.Contains(string(data), "evil.test:443\nINJECTED") {
		t.Fatalf("newline was not sanitized from target: %q", data)
	}
	got, err := ReadLast(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !strings.HasPrefix(got[0].Target, "evil.test:443") || got[1].Target != "third.test:443" {
		t.Fatalf("ReadLast(2) = %+v", got)
	}
	if _, err := time.Parse(time.RFC3339Nano, got[0].Time); err != nil {
		t.Fatalf("bad timestamp %q: %v", got[0].Time, err)
	}
}

func TestReadLastMissingOrInvalidLines(t *testing.T) {
	if got, err := ReadLast(filepath.Join(t.TempDir(), "absent.jsonl"), 5); err != nil || len(got) != 0 {
		t.Fatalf("missing log: got=%v err=%v", got, err)
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	content := "not json\n" +
		`{"time":"2026-01-01T00:00:00Z","type":"network","target":"a.test:443","decision":"deny","reason":"x"}` + "\n" +
		`{"time":"2026-01-01T00:00:01Z","type":"network","target":"b.test:443","decision":"deny","reason":"y"}` + "\n" +
		`{"truncated":`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadLast(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Target != "b.test:443" {
		t.Fatalf("ReadLast = %+v", got)
	}
}
