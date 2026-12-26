package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePolicy(t *testing.T, root, content string) string {
	t.Helper()
	p := filepath.Join(root, ".agentsec", "policy.yml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func findingBy(t *testing.T, r Report, tool, ruleID string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Tool == tool && f.RuleID == ruleID {
			return f
		}
	}
	t.Fatalf("finding %s/%s not found", tool, ruleID)
	return Finding{}
}

func TestPolicySuppressesAndOverrides(t *testing.T) {
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	writePolicy(t, root, `version: agentsec.policy/v1
fail_on: critical
rules:
  - id: allow-trustgate
    owner: sec@example.com
    expires: 2027-01-01
    tool: trustgate
    rule_id: TG-003
  - id: allow-pd
    owner: sec@example.com
    expires: 2027-01-01
    tool: preflight-detect
    reason: synthetic trace
  - id: downgrade-aig
    owner: sec@example.com
    expires: 2027-01-01
    tool: aig
    severity: low
`)
	fake := defaultFake()
	opts := baseOpts(root, fake)
	opts.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	var progress []string
	opts.Progress = func(line string) { progress = append(progress, line) }
	report, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.FailOn != "critical" {
		t.Errorf("fail_on = %q, want policy critical", report.FailOn)
	}
	if report.Policy == nil {
		t.Fatal("report.Policy is nil")
	}
	pi := report.Policy
	if pi.File != ".agentsec/policy.yml" || pi.Version != "agentsec.policy/v1" || pi.Rules != 3 || pi.PathRules != 0 ||
		pi.Suppressed != 2 || pi.Overridden != 1 || len(pi.Expired) != 0 {
		t.Fatalf("policy info = %+v", pi)
	}
	tg := findingBy(t, report, "trustgate", "TG-003")
	if tg.Policy == nil || tg.Policy.Action != "allow" || tg.Policy.RuleID != "allow-trustgate" || tg.Policy.Owner != "sec@example.com" || tg.Policy.Expires != "2027-01-01" || tg.Fails {
		t.Errorf("trustgate finding = %+v (policy %+v)", tg, tg.Policy)
	}
	pd := findingBy(t, report, "preflight-detect", "PD-008")
	if pd.Policy == nil || pd.Policy.Action != "allow" || pd.Policy.Reason != "synthetic trace" || pd.Fails {
		t.Errorf("preflight-detect finding = %+v", pd)
	}
	aig := findingBy(t, report, "aig", "AIG-001")
	if aig.Severity != "low" || aig.Policy == nil || aig.Policy.Action != "override" || aig.Policy.OriginalSeverity != "high" || aig.Fails {
		t.Errorf("aig finding = %+v (policy %+v)", aig, aig.Policy)
	}
	ap := findingBy(t, report, "agent-preflight", "mcp/plaintext-secret")
	if ap.Policy != nil || ap.Fails || ap.Severity != "high" {
		t.Errorf("agent-preflight finding = %+v", ap)
	}
	s := report.Summary
	if s.ExitCode != 0 || s.Failing != 0 || s.Suppressed != 2 || s.Overridden != 1 {
		t.Errorf("summary = %+v", s)
	}
	if s.Findings != 6 || s.Critical != 2 || s.High != 1 || s.Medium != 2 || s.Low != 1 || s.MaxSeverity != "high" {
		t.Errorf("summary counts = %+v", s)
	}
	if len(progress) == 0 {
		t.Error("expected progress lines")
	}
	joined := strings.Join(progress, "\n")
	if !strings.Contains(joined, "[scan] policy .agentsec/policy.yml: 2 suppressed, 1 overridden, 0 expired rule(s)") {
		t.Errorf("progress missing policy line:\n%s", joined)
	}

	// Text rendering.
	text := Text(report)
	for _, want := range []string{
		"policy: .agentsec/policy.yml (agentsec.policy/v1, 3 rule(s), 0 path rule(s)): 2 suppressed, 1 overridden, 0 expired",
		"[critical] [allowed:allow-trustgate] trustgate TG-003",
		"[low] [policy:downgrade-aig high->low] aig AIG-001",
		"suppressed: 2, overridden: 1, failing: 0",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(OneLine(report), "policy: 2 suppressed, 1 overridden, 0 failing") {
		t.Errorf("one-line missing policy summary: %s", OneLine(report))
	}

	// SARIF: policy suppressions, original severity and run properties.
	doc := SARIF(report)
	var tgRes, aigRes *SARIFResult
	for i := range doc.Runs[0].Results {
		r := &doc.Runs[0].Results[i]
		switch r.RuleID {
		case "trustgate:TG-003":
			tgRes = r
		case "aig:AIG-001":
			aigRes = r
		}
	}
	if tgRes == nil || aigRes == nil {
		t.Fatal("SARIF results missing")
	}
	if len(tgRes.Suppressions) != 1 || tgRes.Suppressions[0].Kind != "external" ||
		!strings.Contains(tgRes.Suppressions[0].Justification, "allowed by policy rule allow-trustgate (owner sec@example.com, expires 2027-01-01)") {
		t.Errorf("trustgate SARIF suppressions = %+v", tgRes.Suppressions)
	}
	if tgRes.Properties["policy"] == nil {
		t.Errorf("trustgate SARIF properties missing policy: %+v", tgRes.Properties)
	}
	if aigRes.Level != "note" || aigRes.Properties["originalSeverity"] != "high" {
		t.Errorf("aig SARIF result = %+v", aigRes)
	}
	runPolicy, _ := doc.Runs[0].Properties["policy"].(map[string]any)
	if runPolicy == nil || runPolicy["suppressed"] != 2 || runPolicy["overridden"] != 1 || runPolicy["file"] != ".agentsec/policy.yml" {
		t.Errorf("SARIF run policy properties = %+v", doc.Runs[0].Properties["policy"])
	}

	// Annotations: suppressed findings are omitted; remaining medium+ get warnings.
	ann := Annotations(report)
	if strings.Contains(ann, "trustgate") || strings.Contains(ann, "aig") || strings.Contains(ann, "preflight-detect") {
		t.Errorf("annotations should omit suppressed/overridden-to-low findings:\n%s", ann)
	}
	for _, want := range []string{
		"::warning file=app/.mcp.json,line=7,title=agent-preflight mcp/plaintext-secret::",
		"::warning file=keycloak/keycloak.env,line=7,title=preflight keycloak/bootstrap-admin::",
	} {
		if !strings.Contains(ann, want) {
			t.Errorf("annotations missing %q:\n%s", want, ann)
		}
	}

	// An explicit --fail-on overrides the policy threshold: high now fails on the remaining high finding.
	fake2 := defaultFake()
	opts2 := baseOpts(root, fake2)
	opts2.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	opts2.FailOn = "high"
	r2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Summary.ExitCode != 2 || r2.Summary.Failing != 1 {
		t.Errorf("explicit fail-on summary = %+v", r2.Summary)
	}
	ap2 := findingBy(t, r2, "agent-preflight", "mcp/plaintext-secret")
	if !ap2.Fails || ap2.Policy != nil {
		t.Errorf("expected agent-preflight finding to fail: %+v", ap2)
	}
	if tg2 := findingBy(t, r2, "trustgate", "TG-003"); tg2.Fails {
		t.Errorf("policy-allowed trustgate finding must not fail: %+v", tg2)
	}
	// Baseline statuses survive policy matching.
	if r2.Policy == nil || r2.Policy.Suppressed != 2 {
		t.Errorf("policy info with explicit fail-on = %+v", r2.Policy)
	}
}

func TestPolicyExpiryAndPathThresholds(t *testing.T) {
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	writePolicy(t, root, `version: agentsec.policy/v1
fail_on: none
paths:
  - pattern: ".github/**"
    fail_on: critical
  - pattern: "app/**"
    fail_on: critical
    tools: [agent-preflight]
rules:
  - id: expired-rule
    owner: sec@example.com
    expires: 2026-12-01
    tool: aig
`)
	fake := defaultFake()
	opts := baseOpts(root, fake) // Now = 2026-12-22
	opts.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	report, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	pi := report.Policy
	if pi == nil || pi.PathRules != 2 || len(pi.Expired) != 1 || pi.Expired[0] != "expired-rule" {
		t.Fatalf("policy info = %+v", pi)
	}
	if len(pi.Warnings) != 1 || !strings.Contains(pi.Warnings[0], `rule "expired-rule" expired on 2026-12-01 and was ignored`) {
		t.Errorf("warnings = %+v", pi.Warnings)
	}
	// Expired rule is not applied.
	aig := findingBy(t, report, "aig", "AIG-001")
	if aig.Policy != nil || aig.Severity != "high" {
		t.Errorf("expired rule must not apply: %+v", aig)
	}
	// Only the trustgate critical in .github/** crosses its path threshold (critical).
	tg := findingBy(t, report, "trustgate", "TG-003")
	if !tg.Fails {
		t.Errorf("trustgate finding should fail via .github/** threshold: %+v", tg)
	}
	// preflight-detect critical in traces/ is under fail_on: none and not covered by a path rule.
	if pd := findingBy(t, report, "preflight-detect", "PD-008"); pd.Fails {
		t.Errorf("preflight-detect should not fail under fail_on none: %+v", pd)
	}
	// agent-preflight high in app/ has a critical threshold, medium finding in keycloak has none.
	if ap := findingBy(t, report, "agent-preflight", "mcp/plaintext-secret"); ap.Fails {
		t.Errorf("agent-preflight high should not fail under app/** critical threshold: %+v", ap)
	}
	if report.FailOn != "none" || report.Summary.ExitCode != 2 || report.Summary.Failing != 1 {
		t.Errorf("fail_on=%q summary=%+v", report.FailOn, report.Summary)
	}
	text := Text(report)
	if !strings.Contains(text, `policy warning: rule "expired-rule" expired on 2026-12-01 and was ignored`) {
		t.Errorf("text missing policy warning:\n%s", text)
	}
	if !strings.Contains(text, "exit code: 2 (findings at or above fail-on/policy thresholds)") {
		t.Errorf("text exit line:\n%s", text)
	}
	ann := Annotations(report)
	if !strings.Contains(ann, "::error file=.github/workflows/pr.yml,title=trustgate TG-003::") {
		t.Errorf("annotations missing failing finding:\n%s", ann)
	}

	// Explicit --fail-on none disables policy path thresholds too.
	fake2 := defaultFake()
	opts2 := baseOpts(root, fake2)
	opts2.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	opts2.FailOn = "none"
	r2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	if r2.FailOn != "none" || r2.Summary.ExitCode != 0 || r2.Summary.Failing != 0 {
		t.Errorf("explicit none should override path thresholds: fail_on=%q summary=%+v", r2.FailOn, r2.Summary)
	}
	tg2 := findingBy(t, r2, "trustgate", "TG-003")
	if tg2.Fails {
		t.Errorf("finding must not fail with explicit --fail-on none: %+v", tg2)
	}
}

func TestPolicyDefaultFailOnAndErrors(t *testing.T) {
	root := setupWorkspace(t)
	writePolicy(t, root, "version: agentsec.policy/v1\nfail_on: medium\n")
	fake := defaultFake()
	opts := baseOpts(root, fake)
	opts.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	report, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.FailOn != "medium" || report.Summary.ExitCode != 2 || report.Policy == nil {
		t.Errorf("fail_on=%q summary=%+v", report.FailOn, report.Summary)
	}
	if report.Policy != nil && report.Policy.File != ".agentsec/policy.yml" {
		t.Errorf("policy file = %q", report.Policy.File)
	}

	// Policy without fail_on falls back to the default high.
	writePolicy(t, root, "version: agentsec.policy/v1\n")
	fake2 := defaultFake()
	opts2 := baseOpts(root, fake2)
	opts2.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	r2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	if r2.FailOn != DefaultFailOn || r2.Summary.ExitCode != 2 {
		t.Errorf("default fail_on=%q summary=%+v", r2.FailOn, r2.Summary)
	}

	// Invalid policies fail before any scanner runs.
	for name, content := range map[string]string{
		"missing-version": "fail_on: high\n",
		"unknown-key":     "version: agentsec.policy/v1\nbogus: 1\n",
		"bad-yaml":        "version: [unterminated\n",
		"missing-owner":   "version: agentsec.policy/v1\nrules:\n  - id: x\n    expires: 2027-01-01\n    tool: aig\n",
	} {
		writePolicy(t, root, content)
		fake3 := defaultFake()
		opts3 := baseOpts(root, fake3)
		opts3.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
		if _, err := Run(context.Background(), opts3); err == nil {
			t.Errorf("%s: expected a policy error", name)
		}
		if len(fake3.calls) != 0 {
			t.Errorf("%s: scanners ran despite invalid policy (%d calls)", name, len(fake3.calls))
		}
	}
	// Missing policy file is a setup error too.
	fake4 := defaultFake()
	opts4 := baseOpts(root, fake4)
	opts4.PolicyFile = filepath.Join(root, "nope.yml")
	if _, err := Run(context.Background(), opts4); err == nil {
		t.Error("expected error for missing policy file")
	}
	if len(fake4.calls) != 0 {
		t.Error("scanners ran despite missing policy file")
	}
}

func TestPolicyWithBaseline(t *testing.T) {
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	fake := defaultFake()
	first, err := Run(context.Background(), baseOpts(root, fake))
	if err != nil {
		t.Fatal(err)
	}
	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	writeJSONFile(t, baselinePath, first)
	writePolicy(t, root, `version: agentsec.policy/v1
rules:
  - id: allow-aig
    owner: sec@example.com
    expires: 2027-01-01
    tool: aig
  - id: allow-new-pd
    owner: sec@example.com
    expires: 2027-01-01
    tool: preflight-detect
    rule_id: PD-009
`)
	// Second scan: same findings plus a new preflight-detect finding PD-009.
	fake2 := defaultFake()
	fake2.outputs["preflight-detect"] = func(root string) (string, string, int) {
		return `{"schema":"preflight-detect.report/v1","findings":[
			{"rule_id":"PD-008","title":"Credential exfil","severity":"critical","description":"read then egress","events":[{"source.file":"` + filepath.ToSlash(filepath.Join(root, "traces", "attack.jsonl")) + `","source.line":2}]},
			{"rule_id":"PD-009","title":"New critical","severity":"critical","description":"brand new","events":[{"source.file":"` + filepath.ToSlash(filepath.Join(root, "traces", "new.jsonl")) + `","source.line":1}]}
		]}`, "", 0
	}
	opts := baseOpts(root, fake2)
	opts.BaselineFile = baselinePath
	opts.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	report, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.Baseline == nil || report.Baseline.New != 1 || report.Baseline.Existing != 6 || report.Baseline.Fixed != 0 {
		t.Fatalf("baseline = %+v", report.Baseline)
	}
	newPD := findingBy(t, report, "preflight-detect", "PD-009")
	if newPD.Status != "new" || newPD.Policy == nil || newPD.Policy.Action != "allow" || newPD.Fails {
		t.Errorf("new allowed finding = %+v", newPD)
	}
	if report.Summary.ExitCode != 0 || report.Summary.Failing != 0 {
		t.Errorf("summary = %+v", report.Summary)
	}
	if report.Policy == nil || report.Policy.Suppressed != 2 || report.Policy.Overridden != 0 {
		t.Errorf("policy info = %+v", report.Policy)
	}
	// NewMaxSeverity excludes the allowed new finding: only PD-008 (existing, critical) is counted as new? No:
	// PD-009 is the only new finding and it is allowed, so new_max_severity stays none.
	if report.Baseline.NewMaxSeverity != "none" {
		t.Errorf("new_max_severity = %q, want none (allowed)", report.Baseline.NewMaxSeverity)
	}
	// Without the policy the new critical finding fails the baseline scan.
	fake3 := defaultFake()
	fake3.outputs["preflight-detect"] = fake2.outputs["preflight-detect"]
	opts3 := baseOpts(root, fake3)
	opts3.BaselineFile = baselinePath
	r3, err := Run(context.Background(), opts3)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Summary.ExitCode != 2 || r3.Summary.Failing != 1 || r3.Baseline.NewMaxSeverity != "critical" {
		t.Errorf("without policy: baseline=%+v summary=%+v", r3.Baseline, r3.Summary)
	}
}

func TestAnnotationsEscaping(t *testing.T) {
	report := Report{Findings: []Finding{
		{Tool: "trustgate", RuleID: "TG-003", Severity: "critical", Message: "line1\n::error evil: x,y %\rz", File: "a/b, c: d.yml", Line: 4, Fails: true, Suggestion: "fix"},
		{Tool: "aig", RuleID: "AIG-001", Severity: "medium", Message: "warn"},
		{Tool: "aig", RuleID: "AIG-002", Severity: "low", Message: "quiet"},
		{Tool: "aig", RuleID: "AIG-003", Severity: "high", Message: "allowed", Policy: &FindingPolicy{RuleID: "x", Action: "allow"}},
	}}
	out := Annotations(report)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 annotation lines, got %d:\n%s", len(lines), out)
	}
	wantErr := "::error file=a/b%2C c%3A d.yml,line=4,title=trustgate TG-003::line1%0A::error evil: x,y %25%0Dz (fix: fix)"
	if lines[0] != wantErr {
		t.Errorf("error annotation:\n got %q\nwant %q", lines[0], wantErr)
	}
	if !strings.HasPrefix(lines[1], "::warning title=aig AIG-001::warn") {
		t.Errorf("warning annotation = %q", lines[1])
	}
	if strings.Contains(out, "AIG-002") || strings.Contains(out, "AIG-003") {
		t.Errorf("unexpected annotations for low/allowed findings:\n%s", out)
	}
	// JSON round-trip of a report with policy data keeps the contract fields.
	b, err := json.Marshal(report)
	if err != nil || !strings.Contains(string(b), `"fails":true`) {
		t.Errorf("json marshal: %v %s", err, b)
	}
}
