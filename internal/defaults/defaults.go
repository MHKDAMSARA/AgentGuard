// Package defaults embeds the example Claude Code allowlist installed by
// "agentguard init". The authoritative copy with comments is examples/policy.yaml.
package defaults

import _ "embed"

// PolicyYAML is the starter policy. It is a snapshot of Claude Code's official
// network requirements page, not a guess or a claim about future versions.
//
//go:embed policy.yaml
var PolicyYAML []byte
