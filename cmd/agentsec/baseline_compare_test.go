package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/scan"
)

func TestBaselineCompareCoverageCLI(t *testing.T) {
	root, bin := t.TempDir(), buildScanFakes(t)
	t.Setenv("PATH", bin)
	var out, errs bytes.Buffer
	call := func(sub, tools string, extra ...string) int {
		out.Reset()
		errs.Reset()
		args := []string{"baseline", sub, root, "--tools", tools, "--bin-dir", bin}
		return run(append(args, extra...), nil, &out, &errs)
	}
	if call("create", "agent-preflight,preflight") != 0 {
		t.Fatal(errs.String())
	}
	path := filepath.Join(root, scan.BaselineFileName)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if call("compare", "preflight", "--json") != 0 {
		t.Fatal(errs.String())
	}
	var diff scan.ReportDiff
	if err := json.Unmarshal(out.Bytes(), &diff); err != nil || diff.Schema != scan.DiffSchema || diff.Summary.Unchanged != 1 || diff.Summary.Fixed != 0 || diff.Summary.Unverified != 1 {
		t.Fatalf("invalid diff %s: %v", out.String(), err)
	}
	if call("create", "preflight,aig") != 1 {
		t.Fatalf("incomplete baseline accepted: %s", out.String())
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(original, data) {
		t.Fatal("existing baseline changed after failed scan")
	}
}
