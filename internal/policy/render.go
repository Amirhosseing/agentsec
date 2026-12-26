package policy

import (
	"strings"
)

const renderHeader = `# AgentSec scan policy (agentsec.policy/v1).
# Rules in "rules" allow (suppress) matching findings or override their severity;
# each requires an owner and an expiry date (YYYY-MM-DD, inclusive). Expired rules
# are ignored and reported as warnings. See docs/policy.md for the full reference.
`

// Render serialises a policy as deterministic YAML accepted by Parse. Comments
// are not preserved: callers that rewrite a policy file replace it with this
// canonical rendering (the standard header is prepended).
func Render(p Policy) []byte {
	var b strings.Builder
	b.WriteString(renderHeader)
	b.WriteString("version: ")
	b.WriteString(yamlScalar(p.Version))
	b.WriteByte('\n')
	if p.FailOn != "" {
		b.WriteString("fail_on: ")
		b.WriteString(yamlScalar(p.FailOn))
		b.WriteByte('\n')
	}
	if len(p.Paths) > 0 {
		b.WriteString("paths:\n")
		for _, pr := range p.Paths {
			b.WriteString("  - pattern: ")
			b.WriteString(yamlScalar(pr.Pattern))
			b.WriteByte('\n')
			b.WriteString("    fail_on: ")
			b.WriteString(yamlScalar(pr.FailOn))
			b.WriteByte('\n')
			if len(pr.Tools) > 0 {
				b.WriteString("    tools: [")
				for i, t := range pr.Tools {
					if i > 0 {
						b.WriteString(", ")
					}
					b.WriteString(yamlScalar(t))
				}
				b.WriteString("]\n")
			}
		}
	}
	if len(p.Rules) > 0 {
		b.WriteString("rules:\n")
		for _, r := range p.Rules {
			b.WriteString("  - id: ")
			b.WriteString(yamlScalar(r.ID))
			b.WriteByte('\n')
			b.WriteString("    owner: ")
			b.WriteString(yamlScalar(r.Owner))
			b.WriteByte('\n')
			b.WriteString("    expires: ")
			b.WriteString(yamlScalar(r.Expires))
			b.WriteByte('\n')
			if r.Reason != "" {
				b.WriteString("    reason: ")
				b.WriteString(yamlScalar(r.Reason))
				b.WriteByte('\n')
			}
			if r.Tool != "" {
				b.WriteString("    tool: ")
				b.WriteString(yamlScalar(r.Tool))
				b.WriteByte('\n')
			}
			if r.RuleID != "" {
				b.WriteString("    rule_id: ")
				b.WriteString(yamlScalar(r.RuleID))
				b.WriteByte('\n')
			}
			if r.Path != "" {
				b.WriteString("    path: ")
				b.WriteString(yamlScalar(r.Path))
				b.WriteByte('\n')
			}
			if r.Severity != "" {
				b.WriteString("    severity: ")
				b.WriteString(yamlScalar(r.Severity))
				b.WriteByte('\n')
			}
		}
	}
	return []byte(b.String())
}

func yamlScalar(s string) string {
	if s == "" {
		return `""`
	}
	switch s {
	case "true", "True", "TRUE", "false", "False", "FALSE", "null", "Null", "NULL", "~":
		return quoteYAML(s)
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("_./@:+=-", r)) {
			return quoteYAML(s)
		}
	}
	return s
}

func quoteYAML(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				const hex = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hex[(r>>4)&0xf])
				b.WriteByte(hex[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
