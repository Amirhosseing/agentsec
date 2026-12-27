package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBaselineLifecycle(t *testing.T) {
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".agentsec", "baseline-report.json")

	// Create via a scan report with TTL metadata.
	opts := baseOpts(root, defaultFake())
	opts.Now = func() time.Time { return time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC) }
	opts.BaselineTTL = 7 * 24 * time.Hour
	rep, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.BaselineMeta == nil || rep.BaselineMeta.CreatedAt != "2026-12-27T10:00:00Z" || rep.BaselineMeta.ExpiresAt != "2027-01-03T10:00:00Z" {
		t.Fatalf("baseline meta = %+v", rep.BaselineMeta)
	}
	if err := SaveBaselineReport(path, rep); err != nil {
		t.Fatal(err)
	}

	st := InspectBaseline(path, opts.Now())
	if !st.Exists || !st.Valid || st.Expired || st.Findings != 6 || st.CreatedAt != "2026-12-27T10:00:00Z" || st.ExpiresAt != "2027-01-03T10:00:00Z" || st.MaxSeverity != "critical" {
		t.Fatalf("status = %+v", st)
	}
	if expired, _, has := BaselineExpiry(rep, time.Date(2027, 1, 3, 10, 0, 1, 0, time.UTC)); !expired || !has {
		t.Fatalf("expected baseline to be expired after expires_at")
	}
	st2 := InspectBaseline(path, time.Date(2027, 1, 3, 10, 0, 1, 0, time.UTC))
	if !st2.Expired || !st2.HasExpiry {
		t.Fatalf("expired status = %+v", st2)
	}
	if !strings.Contains(PrintBaselineStatus(st2), "EXPIRED") {
		t.Errorf("PrintBaselineStatus = %s", PrintBaselineStatus(st2))
	}

	// Expire metadata update: clear the expiry.
	if err := SetBaselineExpiry(path, time.Time{}, time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	st3 := InspectBaseline(path, time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC))
	if st3.HasExpiry || st3.Expired || st3.CreatedAt != "2026-12-27T10:00:00Z" {
		t.Fatalf("cleared expiry status = %+v", st3)
	}
	// Set a fresh expiry from the current clock.
	if err := SetBaselineExpiry(path, time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC), true); err != nil {
		t.Fatal(err)
	}
	st4 := InspectBaseline(path, time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	if !st4.HasExpiry || st4.Expired || st4.ExpiresAt != "2027-01-05T00:00:00Z" {
		t.Fatalf("fresh expiry status = %+v", st4)
	}

	// Compare against a new report.
	newRep, err := Run(context.Background(), baseOpts(root, defaultFake()))
	if err != nil {
		t.Fatal(err)
	}
	newRep.Findings[5].Policy = &FindingPolicy{RuleID: "waiver", Action: "allow", Owner: "o", Expires: "2030-01-01"}
	newRep.Findings[5].Severity = "low"
	newRep.Findings = append(newRep.Findings, Finding{Tool: "trustgate", RuleID: "TG-099", Severity: "critical", File: ".github/workflows/new.yml", Message: "brand new", Fingerprint: "ffffffffffffffffffffffffffffffff"})
	diff, err := CompareBaseline(path, newRep)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Summary.New != 1 || diff.Summary.Changed != 1 || diff.Summary.Fixed != 0 || diff.Summary.Unchanged != 5 {
		t.Fatalf("diff summary = %+v", diff.Summary)
	}
	if len(diff.New) != 1 {
		t.Errorf("expected 1 new finding, got %+v", diff.New)
	}
	foundTG := false
	for _, f := range diff.New {
		if f.RuleID == "TG-099" && f.Fingerprint == "ffffffffffffffffffffffffffffffff" {
			foundTG = true
		}
	}
	if !foundTG {
		t.Errorf("TG-099 not in new findings: %+v", diff.New)
	}
	if len(diff.Changed) != 1 || diff.Changed[0].PolicyTo != "allow:waiver" {
		t.Errorf("changed findings = %+v", diff.Changed)
	}

	// Prune: keep only one fingerprint.
	ids, err := BaselineFindingIDs(path)
	if err != nil || len(ids) != 6 {
		t.Fatalf("baseline ids = %v (%v)", ids, err)
	}
	keep := map[string]bool{ids[0]: true}
	if err := PruneBaseline(path, keep); err != nil {
		t.Fatal(err)
	}
	st5 := InspectBaseline(path, opts.Now())
	if st5.Findings != 1 {
		t.Fatalf("pruned findings = %d", st5.Findings)
	}
	// Clear the entire baseline.
	if err := PruneBaseline(path, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	st6 := InspectBaseline(path, opts.Now())
	if st6.Findings != 0 {
		t.Fatalf("cleared findings = %d", st6.Findings)
	}
	if st6.MaxSeverity != "none" {
		t.Errorf("cleared max severity = %s", st6.MaxSeverity)
	}

	// Errors.
	if _, err := LoadBaselineReport(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing report should error")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"other/v1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaselineReport(bad); err == nil {
		t.Error("bad schema should error")
	}
	stBad := InspectBaseline(bad, opts.Now())
	if stBad.Valid || stBad.Exists {
		t.Errorf("bad status = %+v", stBad)
	}
	if err := SetBaselineExpiry(filepath.Join(dir, "nope.json"), time.Time{}, time.Time{}, false); err == nil {
		t.Error("SetBaselineExpiry on missing file should error")
	}
	if err := PruneBaseline(filepath.Join(dir, "nope.json"), nil); err == nil {
		t.Error("PruneBaseline on missing file should error")
	}
	// JSON document writer round trip.
	docPath := filepath.Join(dir, "nested", "status.json")
	if err := WriteJSONDocument(docPath, st6); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(docPath)
	if err != nil || !strings.Contains(string(data), `"file": `) {
		t.Fatalf("WriteJSONDocument output: %v %s", err, data)
	}
	var back map[string]any
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
}
