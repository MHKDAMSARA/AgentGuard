// Package proxy implements AgentGuard's allowlist HTTP proxy. The proxy runs
// outside the sandbox and is reached through a Unix socket mounted read-only
// into the sandbox network namespace. It is a CONNECT tunnel, not a TLS
// interception proxy: it can restrict hostnames, not inspect or filter content
// sent to an allowed hostname.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentguard/internal/event"
	"agentguard/internal/policy"
)

// ResolveFunc resolves a validated hostname to IPs. It is replaceable in unit
// tests; production uses the system resolver.
type ResolveFunc func(ctx context.Context, host string) ([]net.IP, error)

// DialFunc dials a literal, already-vetted IP address. It is replaceable in
// unit tests; production uses net.Dialer.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Proxy is a single-hop HTTP proxy for sandboxed clients.
type Proxy struct {
	cfg     *policy.Config
	record  func(event.Event)
	resolve ResolveFunc
	dial    DialFunc

	mu     sync.Mutex
	closed bool
	ln     net.Listener
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// New creates a proxy. record receives every allow and deny decision.
func New(cfg *policy.Config, record func(event.Event)) *Proxy {
	if record == nil {
		record = func(event.Event) {}
	}
	return &Proxy{
		cfg:     cfg,
		record:  record,
		resolve: systemResolve,
		dial:    (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		conns:   make(map[net.Conn]struct{}),
	}
}

func systemResolve(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

type targetDecision struct {
	target string
	host   string
	port   string
	ips    []net.IP
	reason string
	allow  bool
}

// IsForbiddenIP reports whether an address is unsuitable as a public proxy
// destination. In particular: loopback, RFC1918/ULA private, link-local
// (including cloud metadata 169.254.169.254), multicast, unspecified, CGNAT,
// benchmark, reserved and non-global-unicast addresses. IPv4-mapped IPv6
// addresses are checked as IPv4.
func IsForbiddenIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || !addr.IsGlobalUnicast() {
		return true
	}
	for _, p := range forbiddenPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var forbiddenPrefixes = func() []netip.Prefix {
	raw := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// splitAuthority parses "host:port", a bracketed IPv6 literal, or (when
// defaultPort is nonempty) a bare host. It rejects URLs and odd authority
// syntax rather than guessing.
func splitAuthority(authority, defaultPort string) (host, port, canonical string, err error) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return "", "", "", errors.New("empty authority")
	}
	if strings.ContainsAny(authority, "/?#@\\ \t\r\n") {
		return "", "", "", errors.New("invalid authority")
	}
	h, p, splitErr := net.SplitHostPort(authority)
	if splitErr != nil {
		if defaultPort != "" && !strings.Contains(authority, ":") {
			h, p = authority, defaultPort
		} else {
			return "", "", "", splitErr
		}
	}
	if p == "" {
		if defaultPort == "" {
			return "", "", "", errors.New("missing port")
		}
		p = defaultPort
	}
	n, convErr := strconv.Atoi(p)
	if convErr != nil || n < 1 || n > 65535 {
		return "", "", "", errors.New("invalid port")
	}
	// Force decimal digits only ("+443", "0443" edge cases are rejected).
	if strconv.Itoa(n) != p {
		return "", "", "", errors.New("invalid port")
	}
	return h, p, "", nil
}

// check evaluates parsing, allowlisting, DNS and address vetting. It never
// dials. The returned IPs are the only addresses the caller may dial.
func (p *Proxy) check(ctx context.Context, authority, defaultPort string) targetDecision {
	host, port, _, err := splitAuthority(authority, defaultPort)
	if err != nil {
		// Never put an unparsed authority into the log: it may contain a
		// mistyped password, token, or other data passed as userinfo.
		return targetDecision{target: "<invalid proxy target>", reason: "invalid target", allow: false}
	}
	// Raw IPv4 and IPv6 literals are always denied, even if a policy author
	// accidentally wrote one in allow_hosts (Parse rejects those too).
	if ip := net.ParseIP(strings.TrimSuffix(host, ".")); ip != nil {
		return targetDecision{target: net.JoinHostPort(host, port), reason: "raw IP addresses are not allowed"}
	}
	normalized, err := policy.NormalizeHost(host)
	if err != nil {
		return targetDecision{target: "<invalid proxy target>", reason: "invalid hostname"}
	}
	target := net.JoinHostPort(normalized, port)
	if policy.LooksLikeNumericHost(normalized) {
		return targetDecision{target: target, reason: "numeric IP aliases are not allowed"}
	}
	if !p.cfg.Match(normalized) {
		return targetDecision{target: target, reason: "host not in allow_hosts"}
	}

	var ips []net.IP
	if static, ok := p.cfg.LookupIP(normalized); ok {
		ips = []net.IP{static}
	} else {
		resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err = p.resolve(resolveCtx, normalized)
		if err != nil {
			return targetDecision{target: target, reason: "DNS resolution failed"}
		}
	}
	if len(ips) == 0 {
		return targetDecision{target: target, reason: "DNS returned no addresses"}
	}
	// Vet every address before dialing any. A hostname with even one private
	// answer is denied outright, so dual-stack/rebinding tricks cannot smuggle
	// an internal destination through alongside a public one.
	for _, ip := range ips {
		if IsForbiddenIP(ip) {
			return targetDecision{target: target, reason: "host resolves to a forbidden (loopback/private/link-local/special) address"}
		}
	}
	return targetDecision{target: target, host: normalized, port: port, ips: ips, allow: true}
}

func (p *Proxy) emit(kind, target, decision, reason string) {
	p.record(event.New(kind, target, decision, reason))
}

// Serve accepts proxy connections until Close is called.
func (p *Proxy) Serve(ln net.Listener) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		ln.Close()
		return nil
	}
	p.ln = ln
	p.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			conn.Close()
			return nil
		}
		p.conns[conn] = struct{}{}
		p.wg.Add(1)
		p.mu.Unlock()
		go func(c net.Conn) {
			defer p.wg.Done()
			defer func() {
				c.Close()
				p.mu.Lock()
				delete(p.conns, c)
				p.mu.Unlock()
			}()
			p.handleConn(c)
		}(conn)
	}
}

// Close stops accepting, closes active client connections and waits for
// handlers to finish. It must be called before the audit log is closed.
func (p *Proxy) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		if p.ln != nil {
			_ = p.ln.Close()
		}
		for c := range p.conns {
			_ = c.Close()
		}
	}
	p.mu.Unlock()
	p.wg.Wait()
	return nil
}

func writeHTTPError(conn net.Conn, status int, text string) {
	body := "agentguard: " + text + "\n"
	reason := http.StatusText(status)
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, reason, len(body), body)
}

func (p *Proxy) handleConn(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			writeHTTPError(conn, http.StatusBadRequest, "malformed proxy request")
		}
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		p.handleConnect(conn, br, req)
		return
	}
	p.handlePlainHTTP(conn, req)
}

func (p *Proxy) handleConnect(conn net.Conn, br *bufio.Reader, req *http.Request) {
	authority := req.Host
	if authority == "" {
		authority = req.RequestURI
	}
	d := p.check(context.Background(), authority, "443")
	if !d.allow {
		p.emit("network", d.target, "deny", d.reason)
		writeHTTPError(conn, http.StatusForbidden, d.reason)
		return
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	up, err := p.dialFirstAllowed(dialCtx, d.ips, d.port)
	cancel()
	if err != nil {
		p.emit("network", d.target, "deny", "upstream connection failed")
		writeHTTPError(conn, http.StatusBadGateway, "upstream connection failed")
		return
	}
	p.emit("network", d.target, "allow", "host allowed by policy; address vetted")
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		up.Close()
		return
	}
	tunnel(conn, br, up)
}

func (p *Proxy) handlePlainHTTP(conn net.Conn, req *http.Request) {
	if req.URL == nil || req.URL.Host == "" {
		p.emit("network", "<invalid proxy target>", "deny", "invalid target")
		writeHTTPError(conn, http.StatusBadRequest, "proxy request must use an absolute http URL")
		return
	}
	d := p.check(context.Background(), req.URL.Host, "80")
	if !d.allow {
		p.emit("network", d.target, "deny", d.reason)
		writeHTTPError(conn, http.StatusForbidden, d.reason)
		return
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	up, err := p.dialFirstAllowed(dialCtx, d.ips, d.port)
	cancel()
	if err != nil {
		p.emit("network", d.target, "deny", "upstream connection failed")
		writeHTTPError(conn, http.StatusBadGateway, "upstream connection failed")
		return
	}
	defer up.Close()
	p.emit("network", d.target, "allow", "host allowed by policy; address vetted")

	// Send an origin-form request to the vetted IP. The Host header is kept.
	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Close = true
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Keep-Alive")
	req.Header.Set("Connection", "close")
	_ = up.SetDeadline(time.Now().Add(60 * time.Second))
	if err := req.Write(up); err != nil {
		writeHTTPError(conn, http.StatusBadGateway, "upstream write failed")
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), req)
	if err != nil {
		writeHTTPError(conn, http.StatusBadGateway, "upstream response failed")
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	_ = conn.SetWriteDeadline(time.Now().Add(60 * time.Second))
	_ = resp.Write(conn)
}

func (p *Proxy) dialFirstAllowed(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	var lastErr error
	for _, ip := range ips {
		// Use the literal, already-vetted IP. Do not resolve hostnames here.
		conn, err := p.dial(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no vetted addresses")
	}
	return nil, lastErr
}

type closeWriter interface {
	CloseWrite() error
}

// tunnel relays raw bytes in both directions. It deliberately does not parse
// or terminate TLS.
func tunnel(client net.Conn, clientReader io.Reader, up net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, clientReader)
		if cw, ok := up.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		if cw, ok := client.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	// Closing both sides unblocks the other copy if the peer did not half-close.
	_ = up.Close()
	_ = client.Close()
	<-done
}
