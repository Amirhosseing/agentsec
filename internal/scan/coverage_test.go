package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnknownSeverityIsAnErrorNotInfo(t *testing.T) {
	root := setupWorkspace(t)
	for _, severity := range []string{"blocker", ""} {
		fake := defaultFake()
		fake.outputs["agent-preflight"] = func(string) (string, string, int) {
			return fmt.Sprintf(`{"files":1,"findings":[{"rule_id":"mcp/x","severity":%q,"message":"m","file":"app/.mcp.json"}]}`, severity), "", 0
		}
		opts := baseOpts(root, fake)
		opts.Tools = []string{"agent-preflight"}
		report, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		tr := report.Tools[0]
		if tr.Status != StatusError || !strings.Contains(tr.Message, "unknown severity") || report.Summary.ExitCode != 1 {
			t.Errorf("severity %q: tool=%+v exit=%d", severity, tr, report.Summary.ExitCode)
		}
		if len(report.Findings) != 1 || report.Findings[0].Severity != "high" {
			t.Errorf("severity %q: findings=%+v", severity, report.Findings)
		}
	}
}

func TestNoTargetsSentenceMustBeTheWholeOutput(t *testing.T) {
	root := setupWorkspace(t)
	for _, tc := range []struct{ name, out, errOut, want string }{
		{"sentence", "No agent or MCP configuration found.\n", "", StatusNoTargets},
		{"structured", `{"status":"no_targets"}`, "", StatusNoTargets},
		{"inside a longer error", "No agent or MCP configuration found.\n", "panic: runtime error\n", StatusError},
		{"different wording", "nothing to do\n", "", StatusError},
		{"empty", "", "", StatusError},
	} {
		fake := defaultFake()
		fake.outputs["agent-preflight"] = func(string) (string, string, int) { return tc.out, tc.errOut, 1 }
		opts := baseOpts(root, fake)
		opts.Tools = []string{"agent-preflight"}
		report, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := report.Tools[0].Status; got != tc.want {
			t.Errorf("%s: status = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestPartialAIGCoverageIsReported(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The schema may sit anywhere in the file, including across a read boundary.
	for i, pad := range []int{0, 5000, 64*1024 - 12, 200 * 1024} {
		write(fmt.Sprintf("s%d.json", i), `{"pad":"`+strings.Repeat("x", pad)+`","schema":"agent-identity-graph/v1"}`)
	}
	write("other.json", `{"schema":"something-else"}`)
	if got, skipped := FindAIGSnapshots(root, 10); len(got) != 4 || skipped != 0 {
		t.Fatalf("found %d, skipped %d", len(got), skipped)
	}

	for _, requireAll := range []bool{false, true} {
		opts := baseOpts(root, defaultFake())
		opts.Tools = []string{"aig"}
		opts.FailOn = "none"
		opts.MaxSnapshots = 3
		opts.RequireAll = requireAll
		report, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		tr := report.Tools[0]
		if !tr.Incomplete || tr.Targets != 3 || !strings.Contains(tr.Message, "3 of 4") || !strings.Contains(Text(report), "INCOMPLETE") {
			t.Errorf("tool = %+v", tr)
		}
		want := 0
		if requireAll {
			want = 1
		}
		if report.Summary.ExitCode != want {
			t.Errorf("require-all=%v exit = %d, want %d", requireAll, report.Summary.ExitCode, want)
		}
	}
}

func TestSARIFLocationsAndFingerprints(t *testing.T) {
	doc := SARIF(Report{Findings: []Finding{
		{Tool: "a", RuleID: "1", Severity: "high", File: "x.json", Line: 4, Fingerprint: "f1"},
		{Tool: "a", RuleID: "2", Severity: "high", File: "x.json", Fingerprint: "f2"},
		{Tool: "a", RuleID: "3", Severity: "high", Fingerprint: "f3"},
	}})
	for i, want := range []string{"", "f2", "f3"} {
		res := doc.Runs[0].Results[i]
		if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Errorf("result %d has no location", i)
		}
		if got := res.PartialFingerprints["primaryLocationLineHash"]; got != want {
			t.Errorf("result %d hash = %q, want %q", i, got, want)
		}
	}
}
