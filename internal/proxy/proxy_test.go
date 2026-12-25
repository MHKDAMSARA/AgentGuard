package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentguard/internal/event"
	"agentguard/internal/policy"
)

func testPolicy(t *testing.T, yaml string) *policy.Config {
	t.Helper()
	cfg, err := policy.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestCheckEnforcesAllowlistAndAddressPolicy(t *testing.T) {
	cfg := testPolicy(t, `
allow_hosts:
  - good.test
  - "*.good.test"
  - local.test
  - private.test
  - mix.test
  - dnsfail.test
resolve:
  good.test: 1.1.1.1
  local.test: 127.0.0.1
  private.test: 10.2.3.4
`)
	p := New(cfg, nil)
	p.resolve = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "mix.test":
			return []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("10.0.0.7")}, nil
		case "dnsfail.test":
			return nil, errors.New("simulated DNS failure")
		}
		if strings.HasSuffix(host, ".good.test") {
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		}
		return nil, fmt.Errorf("unexpected resolver call for %q", host)
	}
	cases := []struct {
		authority string
		allow     bool
		contains  string
		target    string
	}{
		{"good.test:443", true, "", "good.test:443"},
		{"sub.good.test:8443", true, "", "sub.good.test:8443"},
		{"a.b.good.test:443", true, "", "a.b.good.test:443"},
		{"good.test:443", true, "", "good.test:443"},
		{"GOOD.TEST.:443", true, "", "good.test:443"},
		{"127.0.0.1:443", false, "raw IP", "127.0.0.1:443"},
		{"[::1]:443", false, "raw IP", "[::1]:443"},
		{"2130706433:80", false, "numeric IP", "2130706433:80"},
		{"127.1:80", false, "numeric IP", "127.1:80"},
		{"evil.test:443", false, "not in allow_hosts", "evil.test:443"},
		{"good.test.evil.test:443", false, "not in allow_hosts", "good.test.evil.test:443"},
		{"local.test:443", false, "forbidden", "local.test:443"},
		{"private.test:443", false, "forbidden", "private.test:443"},
		{"mix.test:443", false, "forbidden", "mix.test:443"},
		{"dnsfail.test:443", false, "DNS resolution failed", "dnsfail.test:443"},
		{"good.test:0443", false, "invalid target", "<invalid proxy target>"},
		{"good.test:http", false, "invalid target", "<invalid proxy target>"},
		{"user@good.test:443", false, "invalid target", "<invalid proxy target>"},
	}
	for _, tc := range cases {
		t.Run(tc.authority, func(t *testing.T) {
			d := p.check(context.Background(), tc.authority, "443")
			if d.allow != tc.allow {
				t.Fatalf("allow = %v, want %v (reason %q)", d.allow, tc.allow, d.reason)
			}
			if tc.contains != "" && !strings.Contains(d.reason, tc.contains) {
				t.Fatalf("reason %q does not contain %q", d.reason, tc.contains)
			}
			if tc.target != "" && d.target != tc.target {
				t.Fatalf("target = %q, want %q", d.target, tc.target)
			}
			if d.allow && (len(d.ips) == 0) {
				t.Fatal("allowed decision has no vetted IP")
			}
		})
	}
}

func TestMalformedProxyTargetIsNeverLoggedVerbatim(t *testing.T) {
	cfg := testPolicy(t, "allow_hosts: [good.test]\nresolve: {good.test: 1.1.1.1}\n")
	var mu sync.Mutex
	var events []event.Event
	p := New(cfg, func(ev event.Event) { mu.Lock(); events = append(events, ev); mu.Unlock() })
	// The authority deliberately contains secret-looking userinfo and would
	// previously have ended up verbatim in the "invalid target" audit record.
	d := p.check(context.Background(), "user:TOP_SECRET_VALUE@good.test:443", "443")
	if d.allow || d.target != "<invalid proxy target>" {
		t.Fatalf("decision = %+v", d)
	}
	p.emit("network", d.target, "deny", d.reason)
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || strings.Contains(events[0].Target, "TOP_SECRET_VALUE") ||
		strings.Contains(events[0].Reason, "TOP_SECRET_VALUE") {
		t.Fatalf("malformed target leaked into event: %+v", events)
	}
}

func TestForbiddenIPRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1", "192.0.2.1", "203.0.113.7",
		"::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "2001:db8::1",
	}
	for _, s := range blocked {
		if !IsForbiddenIP(net.ParseIP(s)) {
			t.Errorf("%s should be forbidden", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if IsForbiddenIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

// startTestProxy starts p on a loopback TCP listener. Tests use a custom
// dialer, so no real remote network is involved.
func startTestProxy(t *testing.T, p *Proxy) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = p.Serve(ln)
		close(done)
	}()
	t.Cleanup(func() {
		_ = p.Close()
		<-done
	})
	return ln.Addr().String(), done
}

func TestConnectDialsTheVettedLiteralIPAndTunnels(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	cfg := testPolicy(t, "allow_hosts: [good.test]\nresolve: {good.test: 1.1.1.1}\n")
	var mu sync.Mutex
	var events []event.Event
	p := New(cfg, func(ev event.Event) { mu.Lock(); events = append(events, ev); mu.Unlock() })
	var dialedMu sync.Mutex
	var dialed []string
	p.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialedMu.Lock()
		dialed = append(dialed, address)
		dialedMu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upstream.Addr().String())
	}
	proxyAddr, _ := startTestProxy(t, p)

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "CONNECT good.test:443 HTTP/1.1\r\nHost: good.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT status = %q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("tunnel echoed %q", buf)
	}
	conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for {
		dialedMu.Lock()
		gotDialed := append([]string(nil), dialed...)
		dialedMu.Unlock()
		if len(gotDialed) > 0 || time.Now().After(deadline) {
			if len(gotDialed) != 1 || gotDialed[0] != "1.1.1.1:443" {
				t.Fatalf("dialed %v, want only vetted literal 1.1.1.1:443", gotDialed)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("events = %+v, want exactly one allow record", events)
	}
	if events[0].Decision != "allow" || events[0].Type != "network" ||
		events[0].Target != "good.test:443" || events[0].Reason == "" || events[0].Time == "" {
		t.Fatalf("allow event = %+v", events[0])
	}
}

func TestDeniedConnectReturns403WithoutDialing(t *testing.T) {
	cfg := testPolicy(t, "allow_hosts: [good.test, local.test]\nresolve: {local.test: 127.0.0.1}\n")
	var mu sync.Mutex
	var events []event.Event
	p := New(cfg, func(ev event.Event) { mu.Lock(); events = append(events, ev); mu.Unlock() })
	var dials atomic.Int32
	p.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("test dialer must not be called")
	}
	proxyAddr, _ := startTestProxy(t, p)

	for _, target := range []string{"evil.test:443", "127.0.0.1:443", "local.test:443"} {
		t.Run(target, func(t *testing.T) {
			conn, err := net.Dial("tcp", proxyAddr)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			conn.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", resp.StatusCode)
			}
		})
	}
	if dials.Load() != 0 {
		t.Fatalf("denied targets caused %d upstream dials", dials.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 3 {
		t.Fatalf("events = %+v, want 3 denies", events)
	}
	for _, ev := range events {
		if ev.Decision != "deny" || ev.Reason == "" {
			t.Errorf("bad deny event: %+v", ev)
		}
	}
}

func TestPlainHTTPForwarding(t *testing.T) {
	var gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		fmt.Fprintf(w, "hello from upstream: %s", r.URL.Path)
	}))
	defer upstream.Close()

	cfg := testPolicy(t, "allow_hosts: [good.test]\nresolve: {good.test: 1.1.1.1}\n")
	var eventsMu sync.Mutex
	var events []event.Event
	p := New(cfg, func(ev event.Event) { eventsMu.Lock(); events = append(events, ev); eventsMu.Unlock() })
	p.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upstream.Listener.Addr().String())
	}
	proxyAddr, _ := startTestProxy(t, p)
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get("http://good.test:8080/hello?q=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from upstream: /hello" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	if gotHost != "good.test:8080" {
		t.Fatalf("upstream Host = %q", gotHost)
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) != 1 || events[0].Decision != "allow" || events[0].Target != "good.test:8080" {
		t.Fatalf("events = %+v", events)
	}
	// Do not log URL paths or query strings, which may contain data.
	if strings.Contains(events[0].Target, "?") || strings.Contains(events[0].Reason, "q=") {
		t.Fatalf("event leaked URL path/query: %+v", events[0])
	}
}
