package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/policy"
)

func TestScanPolicyCLI(t *testing.T) {
	binDir := buildScanFakes(t)
	ws := t.TempDir()
	policyPath := filepath.Join(ws, ".agentsec", "policy.yml")
	if err := os.MkdirAll(filepath.Dir(policyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, []byte(`version: agentsec.policy/v1
fail_on: high
rules:
  - id: allow-secret
    owner: sec@example.com
    expires: 2030-01-01
    reason: synthetic test
    tool: agent-preflight
    rule_id: mcp/plaintext-secret
paths:
  - pattern: "nonmatching/**"
    fail_on: critical
`), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer

	// Help lists the new flags.
	if code := run([]string{"scan", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "--policy") || !strings.Contains(out.String(), "--annotations") || !strings.Contains(out.String(), "--no-annotations") {
		t.Fatalf("scan help missing policy/annotations flags: code=%d\n%s", code, out.String())
	}

	// Policy suppresses the high finding -> exit 0; report carries policy details.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--format", "json", "--policy", policyPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("scan --policy json: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var report struct {
		FailOn  string `json:"fail_on"`
		Summary struct {
			Findings   int `json:"findings"`
			Suppressed int `json:"suppressed"`
			Failing    int `json:"failing"`
			ExitCode   int `json:"exit_code"`
		} `json:"summary"`
		Policy *struct {
			File       string   `json:"file"`
			Rules      int      `json:"rules"`
			PathRules  int      `json:"path_rules"`
			Suppressed int      `json:"suppressed"`
			Expired    []string `json:"expired"`
		} `json:"policy"`
		Findings []struct {
			Tool     string `json:"tool"`
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			Fails    bool   `json:"fails"`
			Policy   *struct {
				RuleID string `json:"rule_id"`
				Action string `json:"action"`
				Owner  string `json:"owner"`
			} `json:"policy"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("report JSON: %v\n%s", err, out.String())
	}
	if report.Policy == nil || report.Policy.File != ".agentsec/policy.yml" || report.Policy.Rules != 1 || report.Policy.PathRules != 1 || report.Policy.Suppressed != 1 || len(report.Policy.Expired) != 0 {
		t.Errorf("policy block = %+v", report.Policy)
	}
	if report.FailOn != "high" || report.Summary.Findings != 2 || report.Summary.Suppressed != 1 || report.Summary.Failing != 0 || report.Summary.ExitCode != 0 {
		t.Errorf("report summary = %+v fail_on=%s", report.Summary, report.FailOn)
	}
	var sawAllowed bool
	for _, f := range report.Findings {
		if f.Tool == "agent-preflight" {
			if f.Policy == nil || f.Policy.Action != "allow" || f.Policy.RuleID != "allow-secret" || f.Policy.Owner != "sec@example.com" || f.Fails {
				t.Errorf("agent-preflight finding = %+v policy=%+v", f, f.Policy)
			}
			sawAllowed = true
		}
	}
	if !sawAllowed {
		t.Error("agent-preflight finding missing from report")
	}

	// Text render (and auto annotations because GITHUB_ACTIONS=true).
	t.Setenv("GITHUB_ACTIONS", "true")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--format", "text", "--policy", policyPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("scan --policy text: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	text := out.String()
	for _, want := range []string{"policy: .agentsec/policy.yml (agentsec.policy/v1, 1 rule(s), 1 path rule(s)): 1 suppressed", "[allowed:allow-secret]", "suppressed: 1, overridden: 0, failing: 0", "exit code: 0"} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(errBuf.String(), "::warning file=keycloak/keycloak.env,line=7,title=preflight keycloak/bootstrap-admin::") {
		t.Errorf("auto annotations missing from stderr:\n%s", errBuf.String())
	}
	if strings.Contains(errBuf.String(), "title=agent-preflight ") {
		t.Errorf("allowed finding must not be annotated:\n%s", errBuf.String())
	}
	// --no-annotations suppresses annotations even with GITHUB_ACTIONS=true.
	errBuf.Reset()
	out.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--policy", policyPath, "--no-annotations"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("scan --no-annotations: code=%d err=%s", code, errBuf.String())
	}
	if strings.Contains(errBuf.String(), "::") {
		t.Errorf("--no-annotations still emitted annotations: %s", errBuf.String())
	}

	// Explicit --fail-on overrides the policy: medium now fails on the preflight finding -> exit 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--format", "json", "--policy", policyPath, "--fail-on", "medium"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("scan --policy --fail-on medium: code=%d err=%s", code, errBuf.String())
	}
	var report2 struct {
		Summary struct {
			Failing  int `json:"failing"`
			ExitCode int `json:"exit_code"`
		} `json:"summary"`
		Policy *struct {
			Suppressed int `json:"suppressed"`
		} `json:"policy"`
		Findings []struct {
			Tool   string `json:"tool"`
			Fails  bool   `json:"fails"`
			Policy *struct {
				Action string `json:"action"`
			} `json:"policy"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report2); err != nil {
		t.Fatalf("report2 JSON: %v", err)
	}
	if report2.Summary.Failing != 1 || report2.Summary.ExitCode != 2 || report2.Policy == nil || report2.Policy.Suppressed != 1 {
		t.Errorf("report2 summary=%+v policy=%+v", report2.Summary, report2.Policy)
	}
	for _, f := range report2.Findings {
		if f.Tool == "preflight" && !f.Fails {
			t.Errorf("preflight finding should fail under --fail-on medium: %+v", f)
		}
		if f.Tool == "agent-preflight" && f.Fails {
			t.Errorf("allowed finding must never fail: %+v", f)
		}
	}

	// Invalid policy and missing flag value are setup errors (exit 1).
	badPolicy := filepath.Join(ws, "bad.yml")
	if err := os.WriteFile(badPolicy, []byte("version: agentsec.policy/v1\nbogus: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"scan", ws, "--bin-dir", binDir, "--policy", badPolicy}, "unknown field"},
		{[]string{"scan", ws, "--bin-dir", binDir, "--policy", filepath.Join(ws, "missing.yml")}, "policy"},
		{[]string{"scan", ws, "--bin-dir", binDir, "--policy"}, "--policy requires"},
		{[]string{"scan", ws, "--bin-dir", binDir, "--policy", ""}, "--policy requires"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(tc.args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("scan %v: code=%d err=%q (want %q)", tc.args, code, errBuf.String(), tc.want)
		}
	}
}

func TestInitCreatesValidPolicy(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	if code := run([]string{"init", dir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init: code=%d err=%s", code, errBuf.String())
	}
	pol, err := policy.Load(filepath.Join(dir, ".agentsec", "policy.yml"))
	if err != nil {
		t.Fatalf("generated policy invalid: %v", err)
	}
	if pol.Version != policy.Schema || pol.FailOn != "high" || len(pol.Rules) != 0 || len(pol.Paths) != 0 {
		t.Errorf("generated policy = %+v", pol)
	}
}
