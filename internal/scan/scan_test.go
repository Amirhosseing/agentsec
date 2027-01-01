package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/agentsec/internal/toolset"
)

type execRecord struct {
	tool string
	args []string
	dir  string
}

type fakeScanner struct {
	missing map[string]bool
	outputs map[string]func(root string) (string, string, int)
	calls   []execRecord
}

func (f *fakeScanner) resolve(name string) (toolset.Resolved, bool) {
	tool, ok := toolset.Lookup(name)
	if !ok {
		return toolset.Resolved{}, false
	}
	if f.missing[name] {
		return toolset.Resolved{Tool: tool, Found: false, ErrorMessage: tool.Binary + " not found"}, true
	}
	return toolset.Resolved{Tool: tool, Path: filepath.Join("/fake", tool.Binary), Found: true, Source: "test"}, true
}

func (f *fakeScanner) exec(ctx context.Context, res toolset.Resolved, args []string, dir string) (string, string, int) {
	f.calls = append(f.calls, execRecord{tool: res.Tool.Name, args: append([]string(nil), args...), dir: dir})
	fn := f.outputs[res.Tool.Name]
	if fn == nil {
		return "", "unexpected call to " + res.Tool.Name, 1
	}
	return fn(dir)
}

func defaultFake() *fakeScanner {
	return &fakeScanner{
		outputs: map[string]func(root string) (string, string, int){
			"agent-preflight": func(root string) (string, string, int) {
				return `{"files":7,"findings":[
					{"rule_id":"mcp/plaintext-secret","title":"Literal secret","severity":"error","message":"literal secret in env","suggestion":"use a reference","file":"` + filepath.ToSlash(filepath.Join(root, "app", ".mcp.json")) + `","line":7},
					{"rule_id":"mcp/unpinned-launch","title":"Unpinned launch","severity":"warning","message":"npx unpinned","file":"app/.mcp.json","line":3}
				]}`, "", 0
			},
			"preflight": func(root string) (string, string, int) {
				return `{"findings":[{"rule_id":"keycloak/bootstrap-admin","title":"Weak bootstrap","severity":"warning","message":"weak password","file":"` + filepath.ToSlash(filepath.Join(root, "keycloak", "keycloak.env")) + `","line":7}]}`, "", 0
			},
			"trustgate": func(root string) (string, string, int) {
				return `{"schema":"trustgate.report/v1","findings":[{"id":"TG-003-abc","rule_id":"TG-003","title":"Fork PR role","severity":"critical","message":"pull_request_target can assume role","workflow":".github/workflows/pr.yml","recommendation":"use environment approval"}]}`, "", 0
			},
			"preflight-detect": func(root string) (string, string, int) {
				return `{"schema":"preflight-detect.report/v1","files_scanned":2,"findings":[{"rule_id":"PD-008","title":"Credential exfil","severity":"critical","description":"read then egress","events":[{"source.file":"` + filepath.ToSlash(filepath.Join(root, "traces", "attack.jsonl")) + `","source.line":2}]}]}`, "", 0
			},
			"aig": func(root string) (string, string, int) {
				return `{"schema":"agent-identity-graph.report/v1","findings":[{"rule_id":"AIG-001","title":"Admin reachable","severity":"high","summary":"agent can reach admin","explanation":"2-hop path","remediation":"scope down"}]}`, "", 0
			},
		},
	}
}

func setupWorkspace(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	must := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must("app/.mcp.json", `{"mcpServers":{}}`)
	must("keycloak/keycloak.env", "KC_BOOTSTRAP_ADMIN_PASSWORD=changeme\n")
	must(".github/workflows/pr.yml", "name: pr\n")
	must("traces/attack.jsonl", "{}\n")
	must("snapshots/aig.json", `{"schema":"agent-identity-graph/v1","nodes":[]}`)
	return root
}

func TestRunAggregatesAndNormalizes(t *testing.T) {
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	fake := defaultFake()
	var progress []string
	report, err := Run(context.Background(), Options{
		Root:     root,
		Resolve:  fake.resolve,
		Exec:     fake.exec,
		Progress: func(line string) { progress = append(progress, line) },
		Now:      func() time.Time { return time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC) },
		Version:  "0.6.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Schema != Schema || report.Version != "0.6.0-test" || report.GeneratedAt != "2026-12-21T10:00:00Z" || report.FailOn != "high" {
		t.Errorf("report header = %+v", report)
	}
	if len(report.Tools) != 5 || len(report.Findings) != 6 {
		t.Fatalf("tools=%d findings=%d", len(report.Tools), len(report.Findings))
	}
	for _, tr := range report.Tools {
		if tr.Status != StatusRan {
			t.Errorf("tool %s status = %+v", tr.Name, tr)
		}
	}
	if report.Tools[0].Targets != 7 || report.Tools[3].Targets != 2 || report.Tools[4].Targets != 1 {
		t.Errorf("targets = %+v", report.Tools)
	}
	// Argument construction: flags verified by the scanner engine.
	wantContains := map[string][]string{
		"agent-preflight":  {"check", "-path", root, "-format", "json", "-fail-on", "none", "-allow-empty"},
		"preflight":        {"check", "-path", root, "-adapter", "auto", "-format", "json", "-fail-on", "none"},
		"trustgate":        {"scan", "--out", "json", "--fail-on", "none", root},
		"preflight-detect": {"scan", "--out", "json", "--fail-on", "none", root},
		"aig":              {"analyze", filepath.Join(root, "snapshots", "aig.json"), "--out", "json", "--fail-on", "none"},
	}
	for _, c := range fake.calls {
		want := wantContains[c.tool]
		if strings.Join(c.args, "|") != strings.Join(want, "|") {
			t.Errorf("%s args = %v, want %v", c.tool, c.args, want)
		}
		if c.dir != root {
			t.Errorf("%s dir = %s, want %s", c.tool, c.dir, root)
		}
	}
	byRule := map[string]Finding{}
	for _, f := range report.Findings {
		byRule[f.Tool+"|"+f.RuleID] = f
		if filepath.IsAbs(f.File) || strings.Contains(f.File, "\\") {
			t.Errorf("finding file not workspace-relative POSIX: %q", f.File)
		}
	}
	if f := byRule["agent-preflight|mcp/plaintext-secret"]; f.Severity != "high" || f.File != "app/.mcp.json" || f.Line != 7 || f.Suggestion != "use a reference" {
		t.Errorf("agent-preflight error finding = %+v", f)
	}
	if f := byRule["agent-preflight|mcp/unpinned-launch"]; f.Severity != "medium" {
		t.Errorf("agent-preflight warning finding = %+v", f)
	}
	if f := byRule["preflight|keycloak/bootstrap-admin"]; f.Severity != "medium" || f.File != "keycloak/keycloak.env" {
		t.Errorf("preflight finding = %+v", f)
	}
	if f := byRule["trustgate|TG-003"]; f.Severity != "critical" || f.File != ".github/workflows/pr.yml" || f.Suggestion != "use environment approval" {
		t.Errorf("trustgate finding = %+v", f)
	}
	if f := byRule["preflight-detect|PD-008"]; f.Severity != "critical" || f.File != "traces/attack.jsonl" || f.Line != 2 || f.Message != "read then egress" {
		t.Errorf("detect finding = %+v", f)
	}
	if f := byRule["aig|AIG-001"]; f.Severity != "high" || f.File != "snapshots/aig.json" || !strings.Contains(f.Message, "2-hop path") || f.Suggestion != "scope down" {
		t.Errorf("aig finding = %+v", f)
	}
	s := report.Summary
	if s.ToolsRun != 5 || s.Findings != 6 || s.Critical != 2 || s.High != 2 || s.Medium != 2 || s.Low != 0 || s.Info != 0 || s.MaxSeverity != "critical" || s.ExitCode != 2 {
		t.Errorf("summary = %+v", s)
	}
	if len(progress) < 10 || !strings.Contains(strings.Join(progress, "\n"), "[scan] trustgate: 1 finding(s)") {
		t.Errorf("progress = %v", progress)
	}

	// fail_on critical still exits 2 (two critical findings); fail_on none exits 0.
	report, err = Run(context.Background(), Options{Root: root, FailOn: "critical", Resolve: fake.resolve, Exec: fake.exec})
	if err != nil || report.Summary.ExitCode != 2 {
		t.Errorf("critical fail_on: exit=%d err=%v", report.Summary.ExitCode, err)
	}
	report, err = Run(context.Background(), Options{Root: root, FailOn: "none", Resolve: fake.resolve, Exec: fake.exec})
	if err != nil || report.Summary.ExitCode != 0 || report.Summary.FailOn != "none" {
		t.Errorf("none fail_on: exit=%d err=%v", report.Summary.ExitCode, err)
	}
	// fail_on info still 2; a subset of tools only.
	report, err = Run(context.Background(), Options{Root: root, Tools: []string{"preflight"}, Resolve: fake.resolve, Exec: fake.exec})
	if err != nil || len(report.Findings) != 1 || report.Summary.ExitCode != 0 || report.Summary.MaxSeverity != "medium" {
		t.Errorf("preflight-only scan: %+v err=%v", report.Summary, err)
	}

	// SARIF: one run, deduped rules with tool-prefixed IDs, locations and levels.
	doc := SARIF(report)
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("sarif doc = %+v", doc)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "AgentSec" || len(run.Results) != 1 || len(run.Tool.Driver.Rules) != 1 {
		t.Errorf("sarif run = %+v", run)
	}
	rule := run.Tool.Driver.Rules[0]
	res := run.Results[0]
	if rule.ID != "preflight:keycloak/bootstrap-admin" || res.RuleID != rule.ID || res.Level != "warning" || res.RuleIndex != 0 {
		t.Errorf("sarif rule/result = %+v / %+v", rule, res)
	}
	if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "keycloak/keycloak.env" || res.Locations[0].PhysicalLocation.Region.StartLine != 7 {
		t.Errorf("sarif location = %+v", res.Locations)
	}
	// Text output mentions tools, findings and the exit line.
	text := Text(report)
	for _, want := range []string{"AgentSec scan", "preflight", "[medium] preflight keycloak/bootstrap-admin", "keycloak/keycloak.env:7", "summary: 1 findings"} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q:\n%s", want, text)
		}
	}
}

func TestRunNoTargetsMissingAndErrors(t *testing.T) {
	root := t.TempDir()
	fake := &fakeScanner{outputs: map[string]func(string) (string, string, int){
		"agent-preflight": func(string) (string, string, int) {
			return "No agent or MCP configuration found.\n", "", 0
		},
		"preflight": func(string) (string, string, int) {
			return "", "preflight: no recognized adapter config found in " + root, 2
		},
		"preflight-detect": func(string) (string, string, int) {
			return "", "preflight-detect: no supported telemetry files found (want .jsonl, .ndjson, .json or .log)", 1
		},
		"trustgate": func(string) (string, string, int) { return "", "", 0 },
		"aig":       func(string) (string, string, int) { return "", "boom", 1 },
	}}
	fake.missing = map[string]bool{"aig": true}
	report, err := Run(context.Background(), Options{Root: root, Resolve: fake.resolve, Exec: fake.exec})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{StatusNoTargets, StatusNoTargets, StatusError, StatusNoTargets, StatusMissing}
	for i, tr := range report.Tools {
		if tr.Status != want[i] {
			t.Errorf("tool %s status = %s want %s (%+v)", tr.Name, tr.Status, want[i], tr)
		}
	}
	// trustgate returned empty stdout without JSON -> error.
	if report.Summary.ToolsError != 1 || report.Summary.ToolsMissing != 1 || report.Summary.ToolsNoTargets != 3 || report.Summary.ToolsRun != 0 || report.Summary.ExitCode != 1 {
		t.Errorf("summary = %+v", report.Summary)
	}
	// All tools missing -> exit 1.
	allMissing := &fakeScanner{missing: map[string]bool{"agent-preflight": true, "preflight": true, "trustgate": true, "preflight-detect": true, "aig": true}}
	report, err = Run(context.Background(), Options{Root: root, Resolve: allMissing.resolve, Exec: allMissing.exec})
	if err != nil || report.Summary.ExitCode != 1 || report.Summary.ToolsMissing != 5 {
		t.Errorf("all missing: %+v err=%v", report.Summary, err)
	}
	// No targets anywhere -> exit 0.
	quiet := &fakeScanner{outputs: map[string]func(string) (string, string, int){
		"agent-preflight": func(string) (string, string, int) { return "No agent or MCP configuration found.\n", "", 0 },
		"preflight":       func(string) (string, string, int) { return "", "no recognized adapter config found", 2 },
		"trustgate": func(string) (string, string, int) {
			return `{"schema":"trustgate.report/v1","findings":[]}`, "", 0
		},
		"preflight-detect": func(string) (string, string, int) {
			return "", "no supported telemetry files found", 1
		},
	}}
	report, err = Run(context.Background(), Options{Root: root, Resolve: quiet.resolve, Exec: quiet.exec})
	if err != nil || report.Summary.ExitCode != 0 || report.Summary.ToolsNoTargets != 4 || report.Summary.ToolsRun != 1 {
		t.Errorf("quiet scan: %+v err=%v", report.Summary, err)
	}
}

func TestOptionsValidationAndRepoDetection(t *testing.T) {
	root := setupWorkspace(t)
	fake := defaultFake()
	if _, err := Run(context.Background(), Options{Root: filepath.Join(root, "missing"), Resolve: fake.resolve, Exec: fake.exec}); err == nil {
		t.Error("missing root should error")
	}
	if _, err := Run(context.Background(), Options{Root: root, FailOn: "severe", Resolve: fake.resolve, Exec: fake.exec}); err == nil {
		t.Error("bad fail_on should error")
	}
	if _, err := Run(context.Background(), Options{Root: root, Tools: []string{"nope"}, Resolve: fake.resolve, Exec: fake.exec}); err == nil || !strings.Contains(err.Error(), "unknown scan tool") {
		t.Errorf("unknown tool err = %v", err)
	}
	if _, err := Run(context.Background(), Options{Root: root, Repo: "bad repo", Resolve: fake.resolve, Exec: fake.exec}); err == nil {
		t.Error("bad repo should error")
	}
	if _, err := Run(context.Background(), Options{Root: root, Resolve: nil, Exec: fake.exec}); err == nil {
		t.Error("nil resolver should error")
	}
	gitDir := filepath.Join(root, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:acme/payments.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DetectRepo(root); got != "acme/payments" {
		t.Errorf("DetectRepo = %q", got)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[remote \"origin\"]\n\turl = https://gitlab.com/acme/payments.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DetectRepo(root); got != "" {
		t.Errorf("DetectRepo non-github = %q", got)
	}
	// Auto-detected repo is passed to trustgate.
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/payments.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake2 := defaultFake()
	ctxFile := filepath.Join(root, "ctx.json")
	if err := os.WriteFile(ctxFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), Options{Root: root, Tools: []string{"trustgate"}, TrustgateContext: ctxFile, Resolve: fake2.resolve, Exec: fake2.exec}); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(fake2.calls[0].args, " ")
	if !strings.Contains(args, "--repo acme/payments") || !strings.Contains(args, "--context "+ctxFile) {
		t.Errorf("trustgate args = %v", fake2.calls[0].args)
	}
	if _, err := Run(context.Background(), Options{Root: root, Tools: []string{"trustgate"}, TrustgateContext: filepath.Join(root, "missing.json"), Resolve: fake2.resolve, Exec: fake2.exec}); err == nil {
		t.Error("missing context file should error")
	}
}

func TestFindAIGSnapshots(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a/snap1.json", `{"schema":"agent-identity-graph/v1"}`)
	write("b/not.json", `{"schema":"something-else"}`)
	write("node_modules/skip.json", `{"schema":"agent-identity-graph/v1"}`)
	write("c/snap2.json", `prefix "agent-identity-graph/v1" suffix`)
	write("d/snap.txt", `{"schema":"agent-identity-graph/v1"}`)
	got, _ := FindAIGSnapshots(root, 10)
	want := []string{filepath.Join(root, "a", "snap1.json"), filepath.Join(root, "c", "snap2.json")}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("snapshots = %v, want %v", got, want)
	}
	if limited, skipped := FindAIGSnapshots(root, 1); len(limited) != 1 || skipped != len(got)-1 {
		t.Errorf("limited snapshots = %v", limited)
	}
}

func TestSeverityAndToolParsing(t *testing.T) {
	cases := map[string]string{"error": "high", "warning": "medium", "note": "low", "CRITICAL": "critical", "info": "info", "weird": "high", "": "high", "high": "high", "low": "low", "medium": "medium"}
	for in, want := range cases {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
	if Rank("critical") <= Rank("high") || Rank("none") != 0 {
		t.Errorf("ranks wrong: %d %d %d", Rank("critical"), Rank("high"), Rank("none"))
	}
	if got, err := ParseTools(nil); err != nil || len(got) != 5 {
		t.Errorf("ParseTools(nil) = %v, %v", got, err)
	}
	if got, err := ParseTools([]string{"AIG", " aig ", "preflight"}); err != nil || strings.Join(got, ",") != "aig,preflight" {
		t.Errorf("ParseTools dupes = %v, %v", got, err)
	}
	if _, err := ParseTools([]string{"catalog"}); err == nil {
		t.Error("catalog is not a scan tool")
	}
	if _, err := ParseTools([]string{"", " "}); err == nil {
		t.Error("empty selection should error")
	}
	if got, err := ValidateFailOn(""); err != nil || got != DefaultFailOn {
		t.Errorf("ValidateFailOn empty = %q, %v", got, err)
	}
	// SARIF JSON marshals cleanly with empty results and no rules.
	doc := SARIF(Report{Version: "0.6.0"})
	b, err := json.Marshal(doc)
	if err != nil || !strings.Contains(string(b), `"version":"2.1.0"`) || !strings.Contains(string(b), `"results":[]`) {
		t.Errorf("empty SARIF = %s, %v", b, err)
	}
	// JSON round-trip of a full report keeps snake_case fields.
	rep := Report{Schema: Schema, Version: "0.6.0", Findings: []Finding{{Tool: "aig", RuleID: "AIG-001", Severity: "high"}}, Tools: []ToolResult{}}
	b, _ = json.Marshal(rep)
	for _, want := range []string{`"schema":"agentsec.report/v1"`, `"rule_id":"AIG-001"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("report JSON missing %s: %s", want, b)
		}
	}
}
