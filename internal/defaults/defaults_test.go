package defaults

import (
	"os"
	"testing"

	"agentguard/internal/policy"
)

func TestEmbeddedPolicyMatchesExampleAndParses(t *testing.T) {
	example, err := os.ReadFile("../../examples/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(example) != string(PolicyYAML) {
		t.Fatal("internal/defaults/policy.yaml and examples/policy.yaml differ; keep them identical")
	}
	cfg, err := policy.Parse(PolicyYAML)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.anthropic.com", "a.b.hcaptcha.com", "x-review.googlesource.com"} {
		normalized, err := policy.NormalizeHost(host)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.Match(normalized) {
			t.Errorf("starter policy does not allow documented host %s", host)
		}
	}
}
