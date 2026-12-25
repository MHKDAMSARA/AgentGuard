package policy

import "testing"

func TestMatchExactAndWildcard(t *testing.T) {
	c, err := Parse([]byte(`
allow_hosts:
  - api.anthropic.com
  - "*.hcaptcha.com"
  - "*-review.googlesource.com"
`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host string
		want bool
	}{
		{"api.anthropic.com", true},
		{"API.ANTHROPIC.COM", true}, // normalized by caller
		{"evil.api.anthropic.com", false},
		{"api.anthropic.com.evil.test", false},
		{"hcaptcha.com", false},
		{"cdn.hcaptcha.com", true},
		{"a.b.hcaptcha.com", true},
		{"evil-hcaptcha.com", false},
		{"hcaptcha.com.evil.test", false},
		{"123-review.googlesource.com", true},
		{"a.123-review.googlesource.com", false},
		{"123-review.googlesource.com.evil.test", false},
		{"123-review-evil.googlesource.com", false},
	}
	for _, tc := range cases {
		host, err := NormalizeHost(tc.host)
		if err != nil {
			t.Fatalf("NormalizeHost(%q): %v", tc.host, err)
		}
		if got := c.Match(host); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestPatternValidationRejectsBroadOrAmbiguousEntries(t *testing.T) {
	bad := []string{
		"", "*", "*.*", "*.api.*.com", "http://example.com", "example.com:443",
		"example.com/path", "user@example.com", "-bad.example", "bad-.example",
		"127.0.0.1", "::1", "[::1]", "example..com", "example.com\\", "exa_mple.com",
	}
	for _, entry := range bad {
		if _, err := NormalizePattern(entry); err == nil {
			t.Errorf("NormalizePattern(%q) succeeded; want error", entry)
		}
	}
}

func TestParseRejectsUnknownFieldsAndBadResolve(t *testing.T) {
	inputs := []string{
		"allow_hosts: []\nallow_host: [a.com]\n",
		"allow_hosts: []\n",
		"allow_hosts: [a.com]\nresolve: {a.com: not-an-ip}\n",
		"allow_hosts: [a.com]\nresolve: {a.com: 127.0.0.1}\n",
		"allow_hosts: [a.com]\n",
	}
	// The second and last are valid; check the invalid ones specifically.
	for i, in := range inputs {
		_, err := Parse([]byte(in))
		wantErr := i == 0 || i == 2
		if (err != nil) != wantErr {
			t.Errorf("case %d: err=%v, wantErr=%v", i, err, wantErr)
		}
	}
}

func TestLooksLikeNumericHost(t *testing.T) {
	for _, h := range []string{"2130706433", "127.1", "0x7f000001", "0177.0.0.1", "127.0.1"} {
		if !LooksLikeNumericHost(h) {
			t.Errorf("%q should look numeric", h)
		}
	}
	for _, h := range []string{"api.anthropic.com", "123.example.com", "0x.example.com", "a.1b"} {
		if LooksLikeNumericHost(h) {
			t.Errorf("%q should not look numeric", h)
		}
	}
}
