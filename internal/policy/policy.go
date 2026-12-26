// Package policy implements agentsec.policy/v1, the scan policy-as-code file
// used by `agentsec scan --policy`, the GitHub Action, the web GUI triage
// helpers and `agentsec init`.
//
// A policy can:
//   - change the default fail-on threshold (`fail_on`),
//   - set per-path fail-on thresholds (`paths`),
//   - allow (suppress) matching findings or override their severity (`rules`),
//     always with an owner and an expiry date.
//
// AgentSec stays dependency-free: the YAML policy format is a strict,
// documented subset parsed by this package (JSON policies are also accepted).
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Schema is the policy document schema identifier.
const Schema = "agentsec.policy/v1"

// DefaultRelPath is the conventional policy location scaffolded by
// `agentsec init` and used by the web GUI triage helpers.
const DefaultRelPath = ".agentsec/policy.yml"

// MaxFileSize bounds policy files read from disk (1 MiB).
const MaxFileSize = 1 << 20

// Limits bound the number of entries accepted in a policy file.
const (
	MaxRules     = 200
	MaxPathRules = 100
)

// KnownTools lists the scanner names accepted in tool matchers.
var KnownTools = []string{"agent-preflight", "preflight", "trustgate", "preflight-detect", "aig"}

var (
	validFailOn   = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true, "none": true}
	validSeverity = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
	ruleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Policy is one agentsec.policy/v1 document.
type Policy struct {
	Version string     `json:"version"`
	FailOn  string     `json:"fail_on,omitempty"`
	Paths   []PathRule `json:"paths,omitempty"`
	Rules   []Rule     `json:"rules,omitempty"`
}

// PathRule changes the fail-on threshold for findings whose file matches
// Pattern (glob) and whose tool is listed in Tools (all tools when empty).
type PathRule struct {
	Pattern string   `json:"pattern"`
	FailOn  string   `json:"fail_on"`
	Tools   []string `json:"tools,omitempty"`
}

// Rule allows a finding (suppresses it) or overrides its severity. It only
// applies while Expires (inclusive, UTC date YYYY-MM-DD) is today or later.
type Rule struct {
	ID       string `json:"id"`
	Owner    string `json:"owner"`
	Reason   string `json:"reason,omitempty"`
	Expires  string `json:"expires"`
	Tool     string `json:"tool,omitempty"`
	RuleID   string `json:"rule_id,omitempty"`
	Path     string `json:"path,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// Decision is the outcome of matching one finding against a policy's rules.
type Decision struct {
	Matched          bool
	Action           string // "allow" (suppress) or "override"
	RuleID           string
	Owner            string
	Reason           string
	Expires          string
	Severity         string // effective severity (equal to the input for allow)
	OriginalSeverity string
}

// New returns a minimal valid policy with the given fail-on threshold.
func New(failOn string) Policy {
	if failOn == "" {
		failOn = "high"
	}
	return Policy{Version: Schema, FailOn: failOn}
}

// Parse parses a JSON or YAML policy document and validates it.
func Parse(data []byte) (Policy, error) {
	if len(data) > MaxFileSize {
		return Policy{}, fmt.Errorf("policy file exceeds %d bytes", MaxFileSize)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return Policy{}, errors.New("policy file is empty")
	}
	var jsonBytes []byte
	if trimmed[0] == '{' {
		jsonBytes = trimmed
	} else {
		converted, err := yamlToJSON(trimmed)
		if err != nil {
			return Policy{}, err
		}
		jsonBytes = converted
	}
	var p Policy
	if err := decodeStrictJSON(jsonBytes, &p); err != nil {
		return Policy{}, fmt.Errorf("policy: %v", err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Load reads, parses and validates a policy file from disk.
func Load(path string) (Policy, error) {
	st, err := os.Stat(path)
	if err != nil {
		return Policy{}, fmt.Errorf("policy %q: %v", path, err)
	}
	if st.IsDir() {
		return Policy{}, fmt.Errorf("policy %q is a directory", path)
	}
	if st.Size() > MaxFileSize {
		return Policy{}, fmt.Errorf("policy %q exceeds %d bytes", path, MaxFileSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("policy %q: %v", path, err)
	}
	p, err := Parse(data)
	if err != nil {
		return Policy{}, fmt.Errorf("policy %q: %v", path, err)
	}
	return p, nil
}

func decodeStrictJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

// ParseDate validates a YYYY-MM-DD expiry date.
func ParseDate(s string) (time.Time, error) {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid date %q (use YYYY-MM-DD)", s)
	}
	return t, nil
}

// Validate checks the policy for schema, glob syntax, duplicates and required
// governance fields (owner and expiry on every rule).
func (p Policy) Validate() error {
	if p.Version != Schema {
		if p.Version == "" {
			return fmt.Errorf("policy: version is required (use %q)", Schema)
		}
		return fmt.Errorf("policy: unsupported version %q (use %q)", p.Version, Schema)
	}
	if p.FailOn != "" && !validFailOn[p.FailOn] {
		return fmt.Errorf("policy: invalid fail_on %q (use critical, high, medium, low, info or none)", p.FailOn)
	}
	if len(p.Paths) > MaxPathRules {
		return fmt.Errorf("policy: at most %d path rules are allowed", MaxPathRules)
	}
	for i, pr := range p.Paths {
		where := fmt.Sprintf("policy: paths[%d]", i)
		if err := ValidatePattern(pr.Pattern); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if !validFailOn[pr.FailOn] {
			return fmt.Errorf("%s: invalid fail_on %q (use critical, high, medium, low, info or none)", where, pr.FailOn)
		}
		for _, tool := range pr.Tools {
			if !IsKnownTool(tool) {
				return fmt.Errorf("%s: unknown tool %q (use %s)", where, tool, strings.Join(KnownTools, ", "))
			}
		}
	}
	if len(p.Rules) > MaxRules {
		return fmt.Errorf("policy: at most %d rules are allowed", MaxRules)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		where := fmt.Sprintf("policy: rules[%d]", i)
		if !ruleIDPattern.MatchString(r.ID) {
			return fmt.Errorf("%s: id %q must match %s", where, r.ID, ruleIDPattern.String())
		}
		if seen[r.ID] {
			return fmt.Errorf("%s: duplicate rule id %q", where, r.ID)
		}
		seen[r.ID] = true
		if strings.TrimSpace(r.Owner) == "" {
			return fmt.Errorf("%s (%s): owner is required", where, r.ID)
		}
		if r.Expires == "" {
			return fmt.Errorf("%s (%s): expires is required (YYYY-MM-DD)", where, r.ID)
		}
		if _, err := ParseDate(r.Expires); err != nil {
			return fmt.Errorf("%s (%s): %v", where, r.ID, err)
		}
		if r.Tool == "" && r.RuleID == "" && r.Path == "" {
			return fmt.Errorf("%s (%s): at least one of tool, rule_id or path is required", where, r.ID)
		}
		if r.Tool != "" && !IsKnownTool(r.Tool) {
			return fmt.Errorf("%s (%s): unknown tool %q (use %s)", where, r.ID, r.Tool, strings.Join(KnownTools, ", "))
		}
		if r.RuleID != "" && strings.ContainsAny(r.RuleID, "\x00\r\n\t") {
			return fmt.Errorf("%s (%s): invalid rule_id %q", where, r.ID, r.RuleID)
		}
		if r.Path != "" {
			if err := ValidatePattern(r.Path); err != nil {
				return fmt.Errorf("%s (%s): %v", where, r.ID, err)
			}
		}
		if r.Severity != "" && !validSeverity[r.Severity] {
			return fmt.Errorf("%s (%s): invalid severity %q (use critical, high, medium, low or info)", where, r.ID, r.Severity)
		}
	}
	return nil
}

// IsKnownTool reports whether name is one of the scanner names accepted in
// policy matchers.
func IsKnownTool(name string) bool {
	for _, t := range KnownTools {
		if t == name {
			return true
		}
	}
	return false
}

// Today returns the UTC calendar date used for expiry checks.
func Today(now time.Time) string {
	return now.UTC().Format("2006-01-02")
}

// RuleActive reports whether a rule's expiry date is today or later.
func RuleActive(r Rule, now time.Time) bool {
	return r.Expires >= Today(now)
}

// ExpiredRuleIDs returns the ids of rules whose expiry date has passed, in
// declaration order. Expired rules are never applied.
func (p Policy) ExpiredRuleIDs(now time.Time) []string {
	var out []string
	for _, r := range p.Rules {
		if !RuleActive(r, now) {
			out = append(out, r.ID)
		}
	}
	return out
}

// Decide evaluates a finding against the policy's rules in declaration order
// and returns the first active match. Expired rules are skipped.
func (p Policy) Decide(tool, ruleID, file, severity string, now time.Time) Decision {
	file = normalizePath(file)
	for _, r := range p.Rules {
		if !RuleActive(r, now) {
			continue
		}
		if r.Tool != "" && !strings.EqualFold(r.Tool, tool) {
			continue
		}
		if r.RuleID != "" && !MatchSimple(r.RuleID, ruleID) {
			continue
		}
		if r.Path != "" && (file == "" || !MatchPath(r.Path, file)) {
			continue
		}
		d := Decision{
			Matched:          true,
			Action:           "allow",
			RuleID:           r.ID,
			Owner:            r.Owner,
			Reason:           r.Reason,
			Expires:          r.Expires,
			Severity:         severity,
			OriginalSeverity: severity,
		}
		if r.Severity != "" {
			d.Action = "override"
			d.Severity = r.Severity
		}
		return d
	}
	return Decision{Severity: severity, OriginalSeverity: severity}
}

// Threshold returns the fail-on threshold that applies to a finding: the first
// matching path rule, or global when none matches. Path rules only match
// findings that carry a file path (a "**" pattern also matches findings
// without one when a tool filter is given).
func (p Policy) Threshold(tool, file, global string) string {
	file = normalizePath(file)
	for _, pr := range p.Paths {
		if len(pr.Tools) > 0 {
			found := false
			for _, t := range pr.Tools {
				if t == tool {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if pr.Pattern == "**" && len(pr.Tools) > 0 && file == "" {
			return pr.FailOn
		}
		if file != "" && MatchPath(pr.Pattern, file) {
			return pr.FailOn
		}
	}
	return global
}

// FindRule returns the rule with the given id.
func (p Policy) FindRule(id string) (Rule, bool) {
	for _, r := range p.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// AddRule validates and appends a rule. The policy is left unchanged on error.
func (p *Policy) AddRule(r Rule) error {
	candidate := Policy{Version: Schema, FailOn: p.FailOn, Paths: p.Paths, Rules: append(append([]Rule(nil), p.Rules...), r)}
	if err := candidate.Validate(); err != nil {
		return err
	}
	p.Rules = candidate.Rules
	return nil
}

// RemoveRule removes the rule with the given id and reports whether it existed.
func (p *Policy) RemoveRule(id string) bool {
	for i, r := range p.Rules {
		if r.ID == id {
			p.Rules = append(p.Rules[:i], p.Rules[i+1:]...)
			return true
		}
	}
	return false
}
