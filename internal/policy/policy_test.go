package policy

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

const sampleYAML = `# AgentSec policy for the demo project
version: agentsec.policy/v1
fail_on: high

paths:
  - pattern: "examples/**"
    fail_on: critical
    tools: [trustgate, preflight-detect]
  - pattern: "fixtures/**"
    fail_on: none
rules:
  - id: demo-secret          # inline comment
    owner: appsec@example.com
    expires: 2027-06-30
    reason: "Synthetic fixture; no real credential"
    tool: agent-preflight
    rule_id: "mcp/plaintext-secret"
    path: "examples/**"
  - id: override-trustgate
    owner: platform-team
    expires: 2027-01-15
    tool: trustgate
    rule_id: "TG-00?"
    severity: low
`

var testNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func TestParseSampleYAML(t *testing.T) {
	p, err := Parse([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Version != Schema || p.FailOn != "high" {
		t.Fatalf("version/fail_on = %q/%q", p.Version, p.FailOn)
	}
	if len(p.Paths) != 2 || p.Paths[0].Pattern != "examples/**" || p.Paths[0].FailOn != "critical" ||
		!reflect.DeepEqual(p.Paths[0].Tools, []string{"trustgate", "preflight-detect"}) {
		t.Fatalf("paths = %+v", p.Paths)
	}
	if len(p.Rules) != 2 {
		t.Fatalf("rules = %+v", p.Rules)
	}
	r := p.Rules[0]
	if r.ID != "demo-secret" || r.Owner != "appsec@example.com" || r.Expires != "2027-06-30" ||
		r.Reason != "Synthetic fixture; no real credential" || r.Tool != "agent-preflight" ||
		r.RuleID != "mcp/plaintext-secret" || r.Path != "examples/**" || r.Severity != "" {
		t.Fatalf("rule[0] = %+v", r)
	}
	if p.Rules[1].Severity != "low" || p.Rules[1].RuleID != "TG-00?" {
		t.Fatalf("rule[1] = %+v", p.Rules[1])
	}
}

func TestParseJSON(t *testing.T) {
	doc := `{"version":"agentsec.policy/v1","fail_on":"medium","rules":[{"id":"r1","owner":"me","expires":"2027-01-01","tool":"aig"}]}`
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse JSON: %v", err)
	}
	if p.FailOn != "medium" || len(p.Rules) != 1 || p.Rules[0].Tool != "aig" {
		t.Fatalf("parsed = %+v", p)
	}
}

func TestParseCommentsAndScalars(t *testing.T) {
	src := `version: agentsec.policy/v1
fail_on: "critical" # quoted
rules:
- id: 'single-quoted'
  owner: "line\nbreak"
  expires: 2030-12-31
  tool: preflight
  rule_id: "x#y"
`
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.FailOn != "critical" || len(p.Rules) != 1 {
		t.Fatalf("policy = %+v", p)
	}
	r := p.Rules[0]
	if r.ID != "single-quoted" || r.Owner != "line\nbreak" || r.RuleID != "x#y" || r.Expires != "2030-12-31" {
		t.Fatalf("rule = %+v", r)
	}
}

func TestParseErrors(t *testing.T) {
	base := "version: agentsec.policy/v1\nfail_on: high\n"
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"empty", "  \n# only comment\n", "empty"},
		{"missing version", "fail_on: high\n", "version is required"},
		{"bad version", "version: agentsec.policy/v2\n", "unsupported version"},
		{"bad fail_on", base + "fail_on: urgent\n", "duplicate key"},
		{"invalid fail_on", "version: agentsec.policy/v1\nfail_on: urgent\n", "invalid fail_on"},
		{"unknown key", base + "bogus: true\n", "unknown field"},
		{"unknown rule key", base + "rules:\n  - id: x\n    owner: o\n    expires: 2027-01-01\n    tool: aig\n    nope: 1\n", "unknown field"},
		{"duplicate key", base + "fail_on: critical\n", "duplicate key"},
		{"tab indent", base + "rules:\n\t- id: x\n", "tabs are not allowed"},
		{"unterminated quote", "version: \"agentsec.policy/v1\n", "unterminated"},
		{"anchor", base + "rules: &r\n", "unsupported YAML syntax"},
		{"block scalar", base + "rules:\n  - id: x\n    owner: |\n", "unsupported YAML syntax"},
		{"flow mapping", base + "paths: {a: b}\n", "flow mappings are not supported"},
		{"nested flow", base + "rules:\n  - id: x\n    owner: [a, [b]]\n", "nested flow"},
		{"multi doc", base + "---\nversion: agentsec.policy/v1\n", "multi-document"},
		{"missing owner", base + "rules:\n  - id: x\n    expires: 2027-01-01\n    tool: aig\n", "owner is required"},
		{"missing expires", base + "rules:\n  - id: x\n    owner: o\n    tool: aig\n", "expires is required"},
		{"bad expires", base + "rules:\n  - id: x\n    owner: o\n    expires: 2027-13-01\n    tool: aig\n", "invalid date"},
		{"no matcher", base + "rules:\n  - id: x\n    owner: o\n    expires: 2027-01-01\n", "at least one of tool, rule_id or path"},
		{"unknown tool", base + "rules:\n  - id: x\n    owner: o\n    expires: 2027-01-01\n    tool: nope\n", "unknown tool"},
		{"unknown path tool", base + "paths:\n  - pattern: \"a/**\"\n    fail_on: low\n    tools: [nope]\n", "unknown tool"},
		{"bad rule id", base + "rules:\n  - id: \"bad id\"\n    owner: o\n    expires: 2027-01-01\n    tool: aig\n", "must match"},
		{"dup rule id", base + "rules:\n  - id: x\n    owner: o\n    expires: 2027-01-01\n    tool: aig\n  - id: x\n    owner: o\n    expires: 2027-01-01\n    tool: trustgate\n", "duplicate rule id"},
		{"bad severity", base + "rules:\n  - id: x\n    owner: o\n    expires: 2027-01-01\n    tool: aig\n    severity: none\n", "invalid severity"},
		{"bad path pattern", base + "rules:\n  - id: x\n    owner: o\n    expires: 2027-01-01\n    path: \"../secrets/**\"\n", "must not contain"},
		{"absolute pattern", base + "paths:\n  - pattern: \"/etc/**\"\n    fail_on: low\n", "must be relative"},
		{"bad path fail_on", base + "paths:\n  - pattern: \"a/**\"\n    fail_on: urgent\n", "invalid fail_on"},
		{"plain colon", base + "rules:\n  - id: x\n    owner: a: b\n", "contains"},
	}
	for _, tc := range cases {
		_, err := Parse([]byte(tc.src))
		if err == nil {
			t.Errorf("%s: expected error containing %q, got nil", tc.name, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not contain %q", tc.name, err.Error(), tc.want)
		}
	}
}

func TestMaxRules(t *testing.T) {
	var b strings.Builder
	b.WriteString("version: agentsec.policy/v1\nrules:\n")
	for i := 0; i < MaxRules+1; i++ {
		b.WriteString("  - id: r")
		b.WriteString(strings.Repeat("x", 1))
		b.WriteString(itoa(i))
		b.WriteString("\n    owner: o\n    expires: 2027-01-01\n    tool: aig\n")
	}
	if _, err := Parse([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("expected limit error, got %v", err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestMatchPath(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"examples/**", "examples/.mcp.json", true},
		{"examples/**", "examples/a/b/c.json", true},
		{"examples/**", "examples", true},
		{"examples/**", "examples2/.mcp.json", false},
		{"**/*.json", "a.json", true},
		{"**/*.json", "x/y/a.json", true},
		{"**/*.json", "x/y/a.txt", false},
		{"a/*/c", "a/b/c", true},
		{"a/*/c", "a/b/d/c", false},
		{"a/**/c", "a/c", true},
		{"a/**/c", "a/b/d/c", true},
		{"src/?.go", "src/a.go", true},
		{"src/?.go", "src/ab.go", false},
		{"docs/**", "src/docs/x.md", false},
		{".github/workflows/*.yml", ".github/workflows/ci.yml", true},
		{"", "a", false},
		{"a", "", false},
	}
	for _, tc := range cases {
		if got := MatchPath(tc.pattern, tc.name); got != tc.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", tc.pattern, tc.name, got, tc.want)
		}
	}
}

func TestValidatePattern(t *testing.T) {
	for _, ok := range []string{"**", "examples/**", "a/*/c?.go", ".github/workflows/*.yml"} {
		if err := ValidatePattern(ok); err != nil {
			t.Errorf("ValidatePattern(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/abs", "C:/x", "a/../b", "./a", "a//b", "a/", "a\\b", "a\nb"} {
		if err := ValidatePattern(bad); err == nil {
			t.Errorf("ValidatePattern(%q) expected error", bad)
		}
	}
}

func TestMatchSimple(t *testing.T) {
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{"mcp/plaintext-secret", "mcp/plaintext-secret", true},
		{"mcp/*", "mcp/plaintext-secret", true},
		{"mcp/*", "mcp/a/b", true},
		{"TG-00?", "TG-003", true},
		{"TG-00?", "TG-0031", false},
		{"*", "", true},
	}
	for _, tc := range cases {
		if got := MatchSimple(tc.pattern, tc.value); got != tc.want {
			t.Errorf("MatchSimple(%q, %q) = %v, want %v", tc.pattern, tc.value, got, tc.want)
		}
	}
}

func TestDecide(t *testing.T) {
	p, err := Parse([]byte(sampleYAML))
	if err != nil {
		t.Fatal(err)
	}
	// Allow match.
	d := p.Decide("agent-preflight", "mcp/plaintext-secret", "examples/.mcp.json", "high", testNow)
	if !d.Matched || d.Action != "allow" || d.RuleID != "demo-secret" || d.Owner != "appsec@example.com" ||
		d.Severity != "high" || d.OriginalSeverity != "high" {
		t.Fatalf("allow decision = %+v", d)
	}
	// Path mismatch: no allow, falls through to no override (trustgate rule has tool trustgate).
	d = p.Decide("agent-preflight", "mcp/plaintext-secret", "src/.mcp.json", "high", testNow)
	if d.Matched {
		t.Fatalf("expected no match, got %+v", d)
	}
	// Override match via wildcard rule id.
	d = p.Decide("trustgate", "TG-003", ".github/workflows/ci.yml", "critical", testNow)
	if !d.Matched || d.Action != "override" || d.RuleID != "override-trustgate" || d.Severity != "low" || d.OriginalSeverity != "critical" {
		t.Fatalf("override decision = %+v", d)
	}
	// Expired rules are skipped and reported.
	expired := p.Decide("trustgate", "TG-003", ".github/workflows/ci.yml", "critical", time.Date(2027, 1, 16, 0, 0, 0, 0, time.UTC))
	if expired.Matched {
		t.Fatalf("expected expired rule to be skipped, got %+v", expired)
	}
	ids := p.ExpiredRuleIDs(time.Date(2027, 1, 16, 0, 0, 0, 0, time.UTC))
	if !reflect.DeepEqual(ids, []string{"override-trustgate"}) {
		t.Fatalf("ExpiredRuleIDs = %v", ids)
	}
	// Expiry date itself is inclusive.
	onExpiry := p.Decide("trustgate", "TG-003", ".github/workflows/ci.yml", "critical", time.Date(2027, 1, 15, 23, 59, 0, 0, time.UTC))
	if !onExpiry.Matched {
		t.Fatalf("expected rule to be active on its expiry date")
	}
	// First matching rule wins.
	first, err := Parse([]byte(`version: agentsec.policy/v1
rules:
  - id: first
    owner: a
    expires: 2030-01-01
    tool: aig
  - id: second
    owner: b
    expires: 2030-01-01
    tool: aig
    severity: low
`))
	if err != nil {
		t.Fatal(err)
	}
	if d := first.Decide("aig", "AIG-001", "x.json", "high", testNow); d.RuleID != "first" || d.Action != "allow" {
		t.Fatalf("first match = %+v", d)
	}
}

func TestThreshold(t *testing.T) {
	p, err := Parse([]byte(sampleYAML))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Threshold("trustgate", "examples/workflows/x.yml", "high"); got != "critical" {
		t.Errorf("examples threshold = %q", got)
	}
	if got := p.Threshold("aig", "examples/workflows/x.yml", "high"); got != "high" {
		t.Errorf("tool-filtered match should not apply: %q", got)
	}
	if got := p.Threshold("aig", "fixtures/a.json", "high"); got != "none" {
		t.Errorf("fixtures threshold = %q", got)
	}
	if got := p.Threshold("aig", "src/a.json", "medium"); got != "medium" {
		t.Errorf("global threshold = %q", got)
	}
	if got := p.Threshold("aig", "", "high"); got != "high" {
		t.Errorf("pathless finding threshold = %q", got)
	}
	// First matching path rule wins, later ones do not override it.
	two, _ := Parse([]byte("version: agentsec.policy/v1\npaths:\n  - pattern: \"a/**\"\n    fail_on: critical\n  - pattern: \"a/b/**\"\n    fail_on: low\n"))
	if got := two.Threshold("aig", "a/b/c", "high"); got != "critical" {
		t.Errorf("first match should win: %q", got)
	}
	// Tool-wide "**" rule applies to pathless findings too.
	toolWide, _ := Parse([]byte("version: agentsec.policy/v1\npaths:\n  - pattern: \"**\"\n    fail_on: none\n    tools: [preflight-detect]\n"))
	if got := toolWide.Threshold("preflight-detect", "", "high"); got != "none" {
		t.Errorf("tool-wide pathless threshold = %q", got)
	}
	if got := toolWide.Threshold("aig", "", "high"); got != "high" {
		t.Errorf("other tool pathless threshold = %q", got)
	}
}

func TestRenderRoundTrip(t *testing.T) {
	p := Policy{
		Version: Schema,
		FailOn:  "high",
		Paths: []PathRule{
			{Pattern: "examples/**", FailOn: "critical", Tools: []string{"trustgate", "aig"}},
			{Pattern: "fixtures/**", FailOn: "none"},
		},
		Rules: []Rule{
			{ID: "demo-secret", Owner: "appsec@example.com", Expires: "2027-06-30", Reason: "Synthetic: \"quoted\" # hash", Tool: "agent-preflight", RuleID: "mcp/plaintext-secret", Path: "examples/**"},
			{ID: "override-1", Owner: "platform team", Expires: "2027-01-15", Tool: "trustgate", RuleID: "TG-00?", Severity: "low"},
			{ID: "unicode", Owner: "sécurité", Expires: "2027-02-01", Path: "docs/**", Reason: "line1\nline2\ttab"},
			{ID: "reserved", Owner: "true", Expires: "2027-02-01", Tool: "aig", Reason: "123"},
		},
	}
	out := Render(p)
	got, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse(Render(p)): %v\n%s", err, out)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatalf("round trip mismatch:\n got %#v\nwant %#v\nrendered:\n%s", got, p, out)
	}
	// Rendering must be deterministic.
	if string(Render(got)) != string(out) {
		t.Fatalf("Render is not deterministic")
	}
}

func TestEmptyPolicyAndRender(t *testing.T) {
	// fail_on and lists are optional; an empty policy is valid.
	p, err := Parse([]byte("version: agentsec.policy/v1\n"))
	if err != nil {
		t.Fatalf("Parse minimal: %v", err)
	}
	if p.FailOn != "" || len(p.Rules) != 0 || len(p.Paths) != 0 {
		t.Fatalf("minimal policy = %+v", p)
	}
	rt, err := Parse(Render(p))
	if err != nil || !reflect.DeepEqual(rt, p) {
		t.Fatalf("minimal round trip: %+v, %v", rt, err)
	}
	// Indentless sequence and null fail_on are accepted.
	p2, err := Parse([]byte("version: agentsec.policy/v1\nfail_on:\nrules:\n- id: a\n  owner: o\n  expires: 2030-01-01\n  tool: aig\n"))
	if err != nil {
		t.Fatalf("Parse indentless: %v", err)
	}
	if p2.FailOn != "" || len(p2.Rules) != 1 || p2.Rules[0].ID != "a" {
		t.Fatalf("indentless policy = %+v", p2)
	}
}

func TestAddRemoveRule(t *testing.T) {
	p := New("medium")
	if err := p.AddRule(Rule{ID: "waiver-1", Owner: "me", Expires: "2027-01-01", Tool: "aig"}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if err := p.AddRule(Rule{ID: "waiver-1", Owner: "me", Expires: "2027-01-01", Tool: "aig"}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate error, got %v", err)
	}
	if err := p.AddRule(Rule{ID: "bad", Tool: "aig"}); err == nil {
		t.Fatalf("expected validation error")
	}
	if len(p.Rules) != 1 {
		t.Fatalf("failed add changed the policy: %+v", p.Rules)
	}
	if !p.RemoveRule("waiver-1") || p.RemoveRule("waiver-1") {
		t.Fatalf("RemoveRule result unexpected")
	}
	if len(p.Rules) != 0 {
		t.Fatalf("rule not removed")
	}
}
