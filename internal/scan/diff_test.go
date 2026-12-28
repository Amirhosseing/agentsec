package scan

import (
	"reflect"
	"testing"
)

func TestDiffReports(t *testing.T) {
	from := Report{Findings: []Finding{
		{Tool: "aig", RuleID: "AIG-001", Severity: "high", File: "a.json", Message: "same", Fingerprint: "11111111111111111111111111111111"},
		{Tool: "trustgate", RuleID: "TG-003", Severity: "critical", File: ".github/workflows/x.yml", Message: "removed", Fingerprint: "22222222222222222222222222222222"},
		{Tool: "preflight", RuleID: "keycloak/x", Severity: "medium", File: "kc.env", Message: "changed", Fingerprint: "33333333333333333333333333333333"},
		{Tool: "agent-preflight", RuleID: "mcp/a", Severity: "high", File: "a/.mcp.json", Message: "policy", Fingerprint: "44444444444444444444444444444444"},
	}}
	to := Report{Tools: []ToolResult{{Name: "trustgate", Status: StatusRan}}, Findings: []Finding{
		{Tool: "aig", RuleID: "AIG-001", Severity: "high", File: "a.json", Message: "same", Fingerprint: "11111111111111111111111111111111"},
		{Tool: "preflight", RuleID: "keycloak/x", Severity: "low", File: "kc.env", Message: "changed", Fingerprint: "33333333333333333333333333333333"},
		{Tool: "agent-preflight", RuleID: "mcp/a", Severity: "high", File: "a/.mcp.json", Message: "policy", Fingerprint: "44444444444444444444444444444444",
			Policy: &FindingPolicy{RuleID: "waiver", Action: "allow", Owner: "o", Expires: "2030-01-01"}},
		{Tool: "trustgate", RuleID: "TG-010", Severity: "critical", File: ".github/workflows/y.yml", Message: "new", Fingerprint: "55555555555555555555555555555555"},
		{Tool: "aig", RuleID: "AIG-011", Severity: "medium", File: "b.json", Message: "new medium", Fingerprint: "66666666666666666666666666666666"},
	}}
	diff := DiffReports(from, to)
	if diff.Schema != DiffSchema {
		t.Errorf("schema = %q", diff.Schema)
	}
	if diff.Summary.Unchanged != 1 || diff.Summary.New != 2 || diff.Summary.Fixed != 1 || diff.Summary.Changed != 2 {
		t.Fatalf("summary = %+v", diff.Summary)
	}
	if diff.Unchanged != 1 {
		t.Errorf("Unchanged = %d", diff.Unchanged)
	}
	if diff.Summary.NewMaxSeverity != "critical" || diff.Summary.FixedMaxSeverity != "critical" {
		t.Errorf("max severities = %+v", diff.Summary)
	}
	if len(diff.New) != 2 || diff.New[0].Tool != "aig" || diff.New[1].Tool != "trustgate" {
		t.Errorf("new = %+v", diff.New)
	}
	if len(diff.Fixed) != 1 || diff.Fixed[0].RuleID != "TG-003" {
		t.Errorf("fixed = %+v", diff.Fixed)
	}
	for _, partial := range []Report{
		{Findings: to.Findings},
		{Findings: to.Findings, Tools: []ToolResult{{Name: "trustgate", Status: StatusMissing}}},
		{Findings: to.Findings, Tools: []ToolResult{{Name: "trustgate", Status: StatusError}}},
		{Findings: to.Findings, Tools: to.Tools, ChangedOnly: &ChangedOnlyInfo{Files: []string{"other.yml"}}},
	} {
		d := DiffReports(from, partial)
		if d.Summary.Fixed != 0 || d.Summary.Unverified != 1 || len(d.Unverified) != 1 || d.Unverified[0].RuleID != "TG-003" {
			t.Errorf("incomplete diff: %+v", d)
		}
	}
	if len(diff.Changed) != 2 {
		t.Fatalf("changed = %+v", diff.Changed)
	}
	// Sorted by tool: agent-preflight (policy change) before preflight (severity change).
	if diff.Changed[0].Tool != "agent-preflight" || !reflect.DeepEqual(diff.Changed[0].Changes, []string{"policy"}) ||
		diff.Changed[0].PolicyFrom != "" || diff.Changed[0].PolicyTo != "allow:waiver" {
		t.Errorf("changed[0] = %+v", diff.Changed[0])
	}
	if diff.Changed[1].Tool != "preflight" || !reflect.DeepEqual(diff.Changed[1].Changes, []string{"severity"}) ||
		diff.Changed[1].SeverityFrom != "medium" || diff.Changed[1].SeverityTo != "low" {
		t.Errorf("changed[1] = %+v", diff.Changed[1])
	}

	// Identical reports: everything unchanged, no new/fixed/changed.
	same := DiffReports(to, to)
	if same.Summary.New != 0 || same.Summary.Fixed != 0 || same.Summary.Changed != 0 || same.Summary.Unchanged != len(to.Findings) {
		t.Errorf("identical diff summary = %+v", same.Summary)
	}
	if same.New == nil || same.Fixed == nil || same.Changed == nil {
		t.Errorf("empty slices must be non-nil for stable JSON")
	}
	// Old reports without fingerprints are supported (computed from fields).
	legacyFrom := Report{Findings: []Finding{{Tool: "aig", RuleID: "AIG-001", Severity: "high", File: "a.json", Message: "m", Title: "t"}}}
	legacyTo := Report{Findings: []Finding{{Tool: "aig", RuleID: "AIG-001", Severity: "low", File: "a.json", Message: "m", Title: "t"}}}
	ld := DiffReports(legacyFrom, legacyTo)
	if ld.Summary.Changed != 1 || ld.Changed[0].SeverityTo != "low" {
		t.Errorf("legacy diff = %+v", ld)
	}
}
