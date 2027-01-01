package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func baseOpts(root string, f *fakeScanner) Options {
	return Options{
		Root:    root,
		Resolve: f.resolve,
		Exec:    f.exec,
		Now:     func() time.Time { return time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC) },
		Version: "0.7.0-test",
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFingerprintsAndBaseline(t *testing.T) {
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	fake := defaultFake()
	first, err := Run(context.Background(), baseOpts(root, fake))
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Findings) != 6 {
		t.Fatalf("first findings = %d", len(first.Findings))
	}
	seen := map[string]bool{}
	for _, f := range first.Findings {
		if len(f.Fingerprint) != 32 {
			t.Errorf("fingerprint %q for %s/%s", f.Fingerprint, f.Tool, f.RuleID)
		}
		if seen[f.Fingerprint] {
			t.Errorf("duplicate fingerprint %s", f.Fingerprint)
		}
		seen[f.Fingerprint] = true
		if f.Status != "" {
			t.Errorf("status without baseline = %q", f.Status)
		}
	}
	// Fingerprints ignore line numbers but change with tool/rule/file/message.
	fp := Finding{Tool: "agent-preflight", RuleID: "mcp/x", File: "a/.mcp.json", Message: "msg", Line: 3}
	fp2 := fp
	fp2.Line = 99
	if FingerprintOf(fp) != FingerprintOf(fp2) {
		t.Error("fingerprint should ignore line numbers")
	}
	fp2.Message = "other"
	if FingerprintOf(fp) == FingerprintOf(fp2) {
		t.Error("fingerprint should change with message")
	}

	outDir := t.TempDir()
	baselinePath := filepath.Join(outDir, "baseline.json")
	writeJSONFile(t, baselinePath, first)

	// Same scan with its own report as baseline: everything existing, exit 0.
	opts := baseOpts(root, fake)
	opts.BaselineFile = baselinePath
	second, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.Baseline == nil {
		t.Fatal("baseline diff missing")
	}
	bd := second.Baseline
	if bd.BaselineFindings != 6 || bd.New != 0 || bd.Existing != 6 || bd.Fixed != 0 || bd.NewMaxSeverity != "none" {
		t.Errorf("baseline diff = %+v", bd)
	}
	if second.Summary.ExitCode != 0 || second.Summary.Findings != 6 {
		t.Errorf("summary with baseline = %+v", second.Summary)
	}
	for _, f := range second.Findings {
		if f.Status != "existing" {
			t.Errorf("finding status = %q, want existing", f.Status)
		}
	}
	// Text and SARIF render the baseline state.
	text := Text(second)
	for _, want := range []string{"baseline: 6 baseline finding(s)", "new 0", "existing 6", "fixed 0", "[existing]"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
	sarif := SARIF(second)
	if len(sarif.Runs[0].Results) != 6 {
		t.Fatalf("sarif results = %d", len(sarif.Runs[0].Results))
	}
	for _, r := range sarif.Runs[0].Results {
		if len(r.Suppressions) != 1 || r.Suppressions[0].Kind != "external" {
			t.Errorf("existing sarif result should be suppressed: %+v", r.Suppressions)
		}
		if r.PartialFingerprints["agentsec/v1"] == "" || r.Properties["baselineStatus"] != "existing" {
			t.Errorf("sarif baseline properties = %+v / %+v", r.PartialFingerprints, r.Properties)
		}
	}
	if props := sarif.Runs[0].Properties; props["baseline"] == nil {
		t.Errorf("sarif run properties missing baseline: %v", props)
	}

	// Baseline containing only one finding: the other becomes new.
	oneOnly := first
	oneOnly.Findings = append([]Finding(nil), first.Findings[:1]...)
	onePath := filepath.Join(outDir, "one.json")
	writeJSONFile(t, onePath, oneOnly)
	opts = baseOpts(root, fake)
	opts.BaselineFile = onePath
	third, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	bd = third.Baseline
	// Baseline has one medium finding (agent-preflight unpinned); the rest are new.
	if bd.New != 5 || bd.Existing != 1 || bd.Fixed != 0 || bd.NewCritical != 2 || bd.NewHigh != 1 || bd.NewMedium != 2 || bd.NewMaxSeverity != "critical" {
		t.Errorf("baseline diff (one) = %+v", bd)
	}
	if third.Summary.ExitCode != 2 {
		t.Errorf("new critical findings should exit 2, got %d", third.Summary.ExitCode)
	}
	sarif = SARIF(third)
	newCount, existingCount := 0, 0
	for _, r := range sarif.Runs[0].Results {
		if len(r.Suppressions) == 0 {
			newCount++
			if r.Properties["baselineStatus"] != "new" {
				t.Errorf("new result status = %v", r.Properties["baselineStatus"])
			}
		} else {
			existingCount++
		}
	}
	if newCount != 5 || existingCount != 1 {
		t.Errorf("sarif new/existing = %d/%d", newCount, existingCount)
	}
	if !strings.Contains(Text(third), "[new]") {
		t.Errorf("text missing [new] marker:\n%s", Text(third))
	}

	// The legacy scanner "gone" did not run, so its finding remains unverified.
	legacy := first
	legacy.Findings = []Finding{
		{Tool: "agent-preflight", RuleID: "mcp/plaintext-secret", Title: "Literal secret", Severity: "high", Message: "literal secret in env", File: "app/.mcp.json"},
		{Tool: "gone", RuleID: "GONE-1", Title: "Old finding", Severity: "low", Message: "gone", File: "old.txt"},
	}
	for i := range legacy.Findings {
		legacy.Findings[i].Fingerprint = ""
	}
	legacyPath := filepath.Join(outDir, "legacy.json")
	writeJSONFile(t, legacyPath, legacy)
	opts = baseOpts(root, fake)
	opts.BaselineFile = legacyPath
	fourth, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	bd = fourth.Baseline
	if bd.BaselineFindings != 2 || bd.New != 5 || bd.Existing != 1 || bd.Fixed != 0 || bd.Unverified != 1 || bd.NewMaxSeverity != "critical" {
		t.Errorf("legacy baseline diff = %+v", bd)
	}
	// Only a new medium finding (below high) plus one existing high: exit 0.
	opts.Tools = []string{"agent-preflight"}
	fifth, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if fifth.Baseline.New != 1 || fifth.Baseline.Existing != 1 || fifth.Baseline.Fixed != 0 || fifth.Baseline.Unverified != 1 || fifth.Baseline.NewMaxSeverity != "medium" || fifth.Summary.ExitCode != 0 {
		t.Errorf("agent-preflight-only baseline: %+v exit=%d", fifth.Baseline, fifth.Summary.ExitCode)
	}

	// A missing tool is unknown coverage, not evidence that its findings were fixed.
	// Scope this baseline to agent-preflight + trustgate, matching the two
	// scanners requested below; unrelated scanners are intentionally unverified.
	scopedBaseline := first
	scopedBaseline.Findings = []Finding{}
	for _, f := range first.Findings {
		if f.Tool == "agent-preflight" || f.Tool == "trustgate" {
			scopedBaseline.Findings = append(scopedBaseline.Findings, f)
		}
	}
	scopedPath := filepath.Join(outDir, "scoped.json")
	writeJSONFile(t, scopedPath, scopedBaseline)
	fake.missing = map[string]bool{"agent-preflight": true}
	opts = baseOpts(root, fake)
	opts.BaselineFile = scopedPath
	opts.Tools = []string{"agent-preflight", "trustgate"}
	missing, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if missing.Baseline == nil || missing.Baseline.Fixed != 0 || missing.Baseline.Unverified != 2 {
		t.Errorf("missing-tool baseline = %+v, want fixed=0 unverified=2", missing.Baseline)
	}
	if missing.Summary.ExitCode != 0 {
		t.Errorf("partial scan remains non-strict by default: %+v", missing.Summary)
	}
	opts.RequireAll = true
	strict, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if strict.Summary.ExitCode != 1 || strict.Baseline.Unverified != 2 || strict.Baseline.Fixed != 0 {
		t.Errorf("require-all missing tool: summary=%+v baseline=%+v", strict.Summary, strict.Baseline)
	}
	fake.missing = nil

	// Invalid baselines fail before scanning.
	for _, tc := range []struct {
		name    string
		content string
		miss    bool
		want    string
	}{
		{"missing", "", true, "baseline"},
		{"badjson", "not json", false, "not valid JSON"},
		{"wrongschema", `{"schema":"other/v1","findings":[]}`, false, "want \"agentsec.report/v1\""},
	} {
		p := filepath.Join(outDir, tc.name+".json")
		if !tc.miss {
			if err := os.WriteFile(p, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		o := baseOpts(root, fake)
		o.BaselineFile = p
		if _, err := Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("baseline %s err = %v (want %q)", tc.name, err, tc.want)
		}
	}
}

func TestChangedOnlyFiltering(t *testing.T) {
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	fake := defaultFake()
	opts := baseOpts(root, fake)
	opts.ChangedOnly = true
	opts.Since = "origin/main"
	opts.ChangedFilesFn = func(r, since string) ([]string, error) {
		if r != root || since != "origin/main" {
			t.Errorf("ChangedFilesFn args = %q %q", r, since)
		}
		return []string{"app/.mcp.json", "traces/attack.jsonl"}, nil
	}
	report, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	// Only the two agent-preflight findings in app/.mcp.json and the detect
	// finding in traces/attack.jsonl survive.
	if len(report.Findings) != 3 {
		t.Fatalf("changed-only findings = %d: %+v", len(report.Findings), report.Findings)
	}
	for _, f := range report.Findings {
		if f.File != "app/.mcp.json" && f.File != "traces/attack.jsonl" {
			t.Errorf("unexpected finding outside changed files: %+v", f)
		}
	}
	ci := report.ChangedOnly
	if ci == nil || ci.Since != "origin/main" || len(ci.Files) != 2 || ci.Files[0] != "app/.mcp.json" || ci.DroppedFindings != 3 {
		t.Errorf("changed_only info = %+v", ci)
	}
	if report.Summary.Findings != 3 || report.Summary.Critical != 1 || report.Summary.High != 1 || report.Summary.Medium != 1 || report.Summary.ExitCode != 2 {
		t.Errorf("summary = %+v", report.Summary)
	}
	if report.Tools[0].Findings != 2 || report.Tools[1].Findings != 0 || report.Tools[3].Findings != 1 || report.Tools[4].Findings != 0 {
		t.Errorf("per-tool displayed counts = %+v", report.Tools)
	}
	text := Text(report)
	for _, want := range []string{"changed-only since origin/main: 2 changed file(s), 3 finding(s) outside changed files dropped", "app/.mcp.json:7", "traces/attack.jsonl:2"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "keycloak/keycloak.env") || strings.Contains(text, "snapshots/aig.json") {
		t.Errorf("text leaks findings outside changed files:\n%s", text)
	}

	// Default since is HEAD; a finding without a file is always kept.
	opts2 := baseOpts(root, fake)
	opts2.ChangedOnly = true
	opts2.ChangedFilesFn = func(r, since string) ([]string, error) {
		if since != "HEAD" {
			t.Errorf("default since = %q, want HEAD", since)
		}
		return nil, nil
	}
	report2, err := Run(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	// trustgate TG-003 gets its file from the workflow path chain, so it is dropped too.
	if len(report2.Findings) != 0 || report2.Summary.ExitCode != 0 || report2.ChangedOnly.DroppedFindings != 6 || report2.ChangedOnly.Files == nil {
		t.Errorf("no changed files: findings=%d exit=%d info=%+v", len(report2.Findings), report2.Summary.ExitCode, report2.ChangedOnly)
	}

	// Changed-only combined with baseline: statuses survive filtering and exit uses new findings only.
	baseline := Report{Schema: Schema}
	full, _ := Run(context.Background(), baseOpts(root, fake))
	baseline.Findings = append([]Finding(nil), full.Findings...)
	bpath := filepath.Join(t.TempDir(), "base.json")
	writeJSONFile(t, bpath, baseline)
	opts3 := baseOpts(root, fake)
	opts3.ChangedOnly = true
	opts3.Since = "main"
	opts3.BaselineFile = bpath
	opts3.ChangedFilesFn = func(r, since string) ([]string, error) { return []string{"app/.mcp.json"}, nil }
	report3, err := Run(context.Background(), opts3)
	if err != nil {
		t.Fatal(err)
	}
	if report3.Baseline == nil || report3.Baseline.New != 0 || report3.Baseline.Existing != 2 || report3.Summary.ExitCode != 0 || len(report3.Findings) != 2 {
		t.Errorf("baseline+changed: %+v findings=%d exit=%d", report3.Baseline, len(report3.Findings), report3.Summary.ExitCode)
	}
	for _, f := range report3.Findings {
		if f.Status != "existing" || f.File != "app/.mcp.json" {
			t.Errorf("baseline+changed finding = %+v", f)
		}
	}

	// Error propagation from the change detector.
	opts4 := baseOpts(root, fake)
	opts4.ChangedOnly = true
	opts4.ChangedFilesFn = func(r, since string) ([]string, error) { return nil, os.ErrNotExist }
	if _, err := Run(context.Background(), opts4); err == nil {
		t.Error("changed-files error should abort the scan")
	}
}

func TestTrustgateFileFromPathChain(t *testing.T) {
	root := setupWorkspace(t)
	fake := defaultFake()
	fake.outputs["trustgate"] = func(root string) (string, string, int) {
		return `{"schema":"trustgate.report/v1","findings":[{"id":"TG-010-x","rule_id":"TG-010","title":"Admin policy","severity":"high","message":"role has admin","workflow":null,"path":["repo:acme/payments","workflow:.github/workflows/pr.yml","job:deploy","role:arn:aws:iam::1:role/x"]}]}`, "", 0
	}
	report, err := Run(context.Background(), Options{Root: root, Tools: []string{"trustgate"}, Resolve: fake.resolve, Exec: fake.exec})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 1 || report.Findings[0].File != ".github/workflows/pr.yml" {
		t.Errorf("trustgate finding file = %+v", report.Findings)
	}
}

func TestGitChangedFiles(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("init", "-q")
	write("a.txt", "one\n")
	write("sub/b.txt", "two\n")
	runGit("add", ".")
	runGit("commit", "-q", "-m", "init")

	// Clean working tree: no changed files.
	got, err := GitChangedFiles(dir, "HEAD")
	if err != nil || len(got) != 0 {
		t.Fatalf("clean: %v, %v", got, err)
	}
	// Working tree modification + untracked file.
	write("a.txt", "one changed\n")
	write("new.txt", "untracked\n")
	got, err = GitChangedFiles(dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "a.txt,new.txt" {
		t.Errorf("worktree changed = %v", got)
	}
	// Non-ASCII names must come back verbatim, both tracked and untracked.
	write("caf\u00e9.json", "{}\n")
	runGit("add", "caf\u00e9.json")
	write("na\u00efve.json", "{}\n")
	got, err = GitChangedFiles(dir, "HEAD")
	if err != nil || strings.Join(got, ",") != "a.txt,caf\u00e9.json,na\u00efve.json,new.txt" {
		t.Errorf("non-ASCII changed = %q, %v", got, err)
	}
	runGit("rm", "-q", "-f", "--cached", "caf\u00e9.json")
	for _, name := range []string{"caf\u00e9.json", "na\u00efve.json"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// Committed change since an older ref.
	runGit("add", "a.txt")
	runGit("commit", "-q", "-m", "change a")
	got, err = GitChangedFiles(dir, "HEAD~1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "a.txt,new.txt" {
		t.Errorf("since HEAD~1 = %v", got)
	}
	// Scan root can be a subdirectory of the repository.
	got, err = GitChangedFiles(filepath.Join(dir, "sub"), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got {
		if strings.HasPrefix(p, "sub/") || filepath.IsAbs(p) {
			t.Errorf("subdir changed path = %v", got)
		}
	}
	// Invalid refs and option-looking refs are rejected; non-repositories error out.
	if _, err := GitChangedFiles(dir, "does-not-exist"); err == nil || !strings.Contains(err.Error(), "not a commit or ref") {
		t.Errorf("bad since err = %v", err)
	}
	if _, err := GitChangedFiles(dir, "--output=/tmp/x"); err == nil || !strings.Contains(err.Error(), "must not start") {
		t.Errorf("option-looking since err = %v", err)
	}
	if _, err := GitChangedFiles(t.TempDir(), "HEAD"); err == nil || !strings.Contains(err.Error(), "git repository") {
		t.Errorf("non-repo err = %v", err)
	}
}

func TestExpiredBaselineIsIgnored(t *testing.T) {
	root := setupWorkspace(t)
	fake := defaultFake()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	full, err := Run(context.Background(), baseOpts(root, fake))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, expires string
		ignored       bool
	}{
		{"active", "2026-12-22T00:00:00Z", false},
		{"expired", "2026-12-20T00:00:00Z", true},
		{"malformed", "not-a-date", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "baseline.json")
			writeJSONFile(t, path, Report{Schema: Schema, Findings: full.Findings, BaselineMeta: &BaselineReportMeta{ExpiresAt: tc.expires}})
			opts := baseOpts(root, fake)
			opts.Now = func() time.Time { return now }
			opts.BaselineFile = path
			report, err := Run(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if (report.BaselineExpired != "") != tc.ignored || (report.Baseline == nil) != tc.ignored {
				t.Errorf("expired=%q baseline=%+v", report.BaselineExpired, report.Baseline)
			}
			wantExit := 0
			if tc.ignored {
				wantExit = 2
			}
			if report.Summary.ExitCode != wantExit {
				t.Errorf("exit = %d, want %d", report.Summary.ExitCode, wantExit)
			}
			if strings.Contains(Text(report), "expired") != tc.ignored {
				t.Errorf("text expiry notice mismatch:\n%s", Text(report))
			}
		})
	}
}

func TestChangedOnlyKeepsTrustgateForTrustInputs(t *testing.T) {
	root := setupWorkspace(t)
	for rel, content := range map[string]string{
		"infra/main.tf": "resource {}\n",
		"infra/iam.yml": "AWSTemplateFormatVersion: '2010-09-09'\n",
		"app/app.yml":   "name: app\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for file, want := range map[string]int{"infra/main.tf": 1, "infra/iam.yml": 1, "infra/deleted.yml": 1, "app/app.yml": 0} {
		opts := baseOpts(root, defaultFake())
		opts.ChangedOnly = true
		opts.ChangedFilesFn = func(string, string) ([]string, error) { return []string{file}, nil }
		report, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Findings) != want || (want == 1 && report.Findings[0].Tool != "trustgate") {
			t.Errorf("%s: findings = %+v, want %d trustgate", file, report.Findings, want)
		}
	}
}

func TestSARIFSecuritySeverityUsesHighest(t *testing.T) {
	doc := SARIF(Report{Findings: []Finding{
		{Tool: "aig", RuleID: "AIG-001", Severity: "medium"},
		{Tool: "aig", RuleID: "AIG-001", Severity: "critical"},
		{Tool: "aig", RuleID: "AIG-002", Severity: "info"},
	}})
	rules := doc.Runs[0].Tool.Driver.Rules
	if got := rules[0].Properties["security-severity"]; got != "9.5" {
		t.Errorf("security-severity = %v", got)
	}
	if _, ok := rules[1].Properties["security-severity"]; ok {
		t.Error("info rule must not carry a score")
	}
}

func TestBaselineFlagsExtraCopiesAndEscalations(t *testing.T) {
	root := setupWorkspace(t)
	item := func(line int, severity string) string {
		return fmt.Sprintf(`{"rule_id":"mcp/x","title":"X","severity":%q,"message":"same","file":"app/.mcp.json","line":%d}`, severity, line)
	}
	run := func(baseline string, items ...string) Report {
		t.Helper()
		fake := defaultFake()
		fake.outputs["agent-preflight"] = func(string) (string, string, int) {
			return `{"files":1,"findings":[` + strings.Join(items, ",") + `]}`, "", 0
		}
		opts := baseOpts(root, fake)
		opts.Tools = []string{"agent-preflight"}
		opts.BaselineFile = baseline
		report, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	save := func(r Report) string {
		path := filepath.Join(t.TempDir(), "baseline.json")
		writeJSONFile(t, path, r)
		return path
	}
	one := run("", item(3, "error"))
	two := run("", item(3, "error"), item(9, "error"))
	medium := run("", item(3, "warning"))
	for _, tc := range []struct {
		name                        string
		baseline                    Report
		items                       []string
		added, existing, gone, code int
	}{
		{"moved line", one, []string{item(50, "error")}, 0, 1, 0, 0},
		{"extra copy", one, []string{item(3, "error"), item(9, "error")}, 1, 1, 0, 2},
		{"one copy fixed", two, []string{item(3, "error")}, 0, 1, 1, 0},
		{"severity increased", medium, []string{item(3, "error")}, 1, 0, 0, 2},
		{"severity decreased", one, []string{item(3, "warning")}, 0, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run(save(tc.baseline), tc.items...)
			b := got.Baseline
			if b.New != tc.added || b.Existing != tc.existing || b.Fixed != tc.gone || got.Summary.ExitCode != tc.code {
				t.Errorf("new=%d existing=%d fixed=%d exit=%d", b.New, b.Existing, b.Fixed, got.Summary.ExitCode)
			}
		})
	}

	// A report without severities must not turn every finding into a new one.
	unknown := one
	unknown.Findings = append([]Finding(nil), one.Findings...)
	unknown.Findings[0].Severity = ""
	if got := run(save(unknown), item(3, "error")); got.Baseline.New != 0 {
		t.Errorf("unknown baseline severity: %+v", got.Baseline)
	}
	// A policy override in the baseline is not a scanner severity change.
	overridden := one
	overridden.Findings = append([]Finding(nil), one.Findings...)
	overridden.Findings[0].Severity = "low"
	overridden.Findings[0].Policy = &FindingPolicy{Action: "override", OriginalSeverity: "high"}
	if got := run(save(overridden), item(3, "error")); got.Baseline.New != 0 {
		t.Errorf("overridden baseline severity: %+v", got.Baseline)
	}

	if d := DiffReports(one, two); d.Summary.New != 1 || d.Summary.Unchanged != 1 || d.Summary.Fixed != 0 {
		t.Errorf("diff with extra copy = %+v", d.Summary)
	}
	if d := DiffReports(two, one); d.Summary.Fixed != 1 || d.Summary.Unchanged != 1 || d.Summary.New != 0 {
		t.Errorf("diff with fixed copy = %+v", d.Summary)
	}
}
