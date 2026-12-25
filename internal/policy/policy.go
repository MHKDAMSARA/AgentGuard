// Package policy implements AgentGuard's small, strict hostname allowlist.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the on-disk policy. The policy lives outside the sandbox.
type Config struct {
	AllowHosts []string          `yaml:"allow_hosts"`
	Resolve    map[string]string `yaml:"resolve,omitempty"`

	exact      map[string]struct{}
	wildcards  []string
	globs      [][]string // label-by-label glob patterns, e.g. ["*-review","googlesource","com"]
	resolvedIP map[string]net.IP
}

// Load reads and validates a policy file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("invalid policy %s: %w", path, err)
	}
	return cfg, nil
}

// Parse validates YAML and compiles the allowlist. Unknown fields are errors,
// so a typo cannot silently turn into a broader or narrower policy.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("policy is empty")
		}
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("policy must contain exactly one YAML document")
		}
		return nil, err
	}
	if cfg.AllowHosts == nil {
		return nil, errors.New("missing required allow_hosts list (use [] to allow nothing)")
	}
	cfg.exact = make(map[string]struct{})
	for i, raw := range cfg.AllowHosts {
		pattern, err := NormalizePattern(raw)
		if err != nil {
			return nil, fmt.Errorf("allow_hosts[%d] %q: %w", i, raw, err)
		}
		if strings.HasPrefix(pattern, "*.") {
			cfg.wildcards = append(cfg.wildcards, strings.TrimPrefix(pattern, "*."))
		} else if strings.Contains(pattern, "*") {
			cfg.globs = append(cfg.globs, strings.Split(pattern, "."))
		} else {
			cfg.exact[pattern] = struct{}{}
		}
	}
	cfg.resolvedIP = make(map[string]net.IP, len(cfg.Resolve))
	for rawHost, rawIP := range cfg.Resolve {
		host, err := NormalizeHost(rawHost)
		if err != nil {
			return nil, fmt.Errorf("resolve key %q: %w", rawHost, err)
		}
		if _, dup := cfg.resolvedIP[host]; dup {
			return nil, fmt.Errorf("resolve has duplicate host %q after normalization", host)
		}
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if ip == nil {
			return nil, fmt.Errorf("resolve[%q] = %q is not a single IP address", rawHost, rawIP)
		}
		cfg.resolvedIP[host] = ip
	}
	return &cfg, nil
}

// NormalizeHost validates an exact DNS hostname for use by the proxy at
// runtime. IP literals, wildcards, ports, URLs, and Unicode are rejected.
func NormalizeHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" {
		return "", errors.New("empty hostname")
	}
	if len(h) > 253 {
		return "", errors.New("hostname is too long")
	}
	if net.ParseIP(h) != nil {
		return "", errors.New("IP literals are not allowed")
	}
	if strings.ContainsAny(h, "*/:@[]%?#\\ \t\r\n") {
		return "", errors.New("hostname contains a forbidden character")
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if err := validateLabel(label); err != nil {
			return "", err
		}
	}
	return h, nil
}

func validateLabel(label string) error {
	if label == "" || len(label) > 63 {
		return errors.New("invalid DNS label length")
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return errors.New("DNS label starts or ends with a hyphen")
	}
	for _, r := range label {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return fmt.Errorf("invalid DNS character %q", r)
		}
	}
	return nil
}

// NormalizePattern validates one allow_hosts entry. An explicit leading "*."
// matches any subdomain depth. An asterisk inside one or more labels (for
// example "*-review.googlesource.com") matches within exactly those labels.
func NormalizePattern(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if p == "" {
		return "", errors.New("empty allowlist entry")
	}
	if strings.HasPrefix(p, "*.") {
		rest := strings.TrimPrefix(p, "*.")
		host, err := NormalizeHost(rest)
		if err != nil {
			return "", errors.New("wildcard must be the leading '*.' followed by a valid hostname")
		}
		return "*." + host, nil
	}
	if strings.Contains(p, "*") {
		labels := strings.Split(p, ".")
		if len(labels) < 2 {
			return "", errors.New("a wildcard pattern must contain at least one dot")
		}
		for _, label := range labels {
			if !strings.Contains(label, "*") {
				if err := validateLabel(label); err != nil {
					return "", err
				}
				continue
			}
			// Validate the label as if each '*' were a normal letter. This
			// permits "*", "*-review", and "v*-api", while still rejecting
			// empty labels, leading/trailing hyphens, and non-DNS characters.
			if err := validateLabel(strings.ReplaceAll(label, "*", "x")); err != nil {
				return "", err
			}
		}
		if len(p) > 253 {
			return "", errors.New("wildcard pattern is too long")
		}
		return p, nil
	}
	host, err := NormalizeHost(p)
	if err != nil {
		return "", err
	}
	return host, nil
}

// Match reports whether an already-normalized hostname is allowed. A wildcard
// "*.example.com" matches subdomains (including deeper ones), not the apex.
func (c *Config) Match(host string) bool {
	if _, ok := c.exact[host]; ok {
		return true
	}
	for _, suffix := range c.wildcards {
		if strings.HasSuffix(host, "."+suffix) && len(host) > len(suffix)+1 {
			return true
		}
	}
	if len(c.globs) > 0 {
		labels := strings.Split(host, ".")
		for _, pattern := range c.globs {
			if len(labels) != len(pattern) {
				continue
			}
			ok := true
			for i := range labels {
				if !matchLabel(pattern[i], labels[i]) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

func matchLabel(pattern, label string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == label
	}
	if !strings.HasPrefix(label, parts[0]) {
		return false
	}
	label = label[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(label, part)
		if i < 0 {
			return false
		}
		label = label[i+len(part):]
	}
	return strings.HasSuffix(label, parts[len(parts)-1])
}

// LookupIP returns a host's explicitly configured IP, if any. This is an
// optional static resolution override; it never grants allowlist permission.
func (c *Config) LookupIP(host string) (net.IP, bool) {
	ip, ok := c.resolvedIP[host]
	return ip, ok
}

// LooksLikeNumericHost catches alternative IPv4 spellings such as
// "2130706433", "127.1", "0x7f000001", or "0177.0.0.1". net.ParseIP rejects
// those, but a later resolver may still interpret them as addresses.
func LooksLikeNumericHost(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) == 0 || len(labels) > 4 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		base := 10
		digits := label
		if strings.HasPrefix(label, "0x") {
			base = 16
			digits = strings.TrimPrefix(label, "0x")
		} else if len(label) > 1 && strings.HasPrefix(label, "0") {
			base = 8
			digits = strings.TrimPrefix(label, "0")
		}
		if digits == "" {
			continue
		}
		for _, r := range digits {
			if !((r >= '0' && r <= '9') || (base == 16 && r >= 'a' && r <= 'f')) {
				return false
			}
		}
	}
	return true
}
