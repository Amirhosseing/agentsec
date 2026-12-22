package recipes

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/toolset"
)

func TestRecipeBuilds(t *testing.T) {
	cat, ok := Lookup("catalog")
	if !ok {
		t.Fatal("catalog recipe missing")
	}
	steps, err := cat.Build([]string{"catalog.json", "a.json", "b.json"}, "")
	if err != nil || len(steps) != 2 {
		t.Fatalf("catalog build = %v, %v", steps, err)
	}
	if got := FormatStep(steps[0]); got != "agentsec catalog import --catalog catalog.json a.json b.json" {
		t.Errorf("format = %q", got)
	}
	if _, err := cat.Build([]string{"catalog.json"}, ""); err == nil {
		t.Error("catalog without artifacts should fail")
	}
	if _, err := cat.Build(nil, ""); err == nil {
		t.Error("catalog without args should fail")
	}

	inc, _ := Lookup("incident")
	if _, err := inc.Build([]string{"case"}, ""); err == nil {
		t.Error("incident without --out-dir should fail")
	}
	steps, err = inc.Build([]string{"case"}, "out")
	if err != nil || len(steps) != 4 {
		t.Fatalf("incident steps = %d, %v", len(steps), err)
	}
	if steps[0].Args[0] != "verify" || steps[1].Args[7] != "out/report.json" {
		t.Errorf("incident steps = %+v", steps)
	}

	vp, ok := Lookup("validate-preflight")
	if !ok {
		t.Fatal("validate-preflight recipe missing")
	}
	steps, err = vp.Build([]string{".", "catalog.json"}, "")
	if err != nil || len(steps) != 2 {
		t.Fatalf("validate-preflight = %+v %v", steps, err)
	}
	if _, err := vp.Build(nil, ""); err == nil {
		t.Error("validate-preflight without args should fail")
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("unknown recipe resolved")
	}

	pl, ok := Lookup("pipeline")
	if !ok {
		t.Fatal("pipeline recipe missing")
	}
	if _, err := pl.Build([]string{"scope.yaml"}, ""); err == nil || !strings.Contains(err.Error(), "--out-dir DIR is required for pipeline") {
		t.Errorf("pipeline without out-dir err = %v", err)
	}
	if _, err := pl.Build(nil, "out"); err == nil {
		t.Error("pipeline without scope should fail")
	}
	if _, err := pl.Build([]string{"scope.yaml", "fixture.json", "extra"}, "out"); err == nil {
		t.Error("pipeline with too many args should fail")
	}
	steps, err = pl.Build([]string{"scope.yaml", "passive.json"}, "out/dir")
	if err != nil || len(steps) != 4 {
		t.Fatalf("pipeline steps = %v, %v", steps, err)
	}
	wantSteps := []string{
		"agentsec mcpmap plan --scope scope.yaml --save-inventory out/dir/mcpmap-inventory.json --passive-fixture passive.json",
		"agentsec aig build --mcpmap out/dir/mcpmap-inventory.json -o out/dir/snapshot.json",
		"agentsec catalog import --catalog out/dir/catalog.json out/dir/mcpmap-inventory.json out/dir/snapshot.json",
		"agentsec catalog stats --catalog out/dir/catalog.json",
	}
	for i, want := range wantSteps {
		if got := FormatStep(steps[i]); got != want {
			t.Errorf("pipeline step %d = %q, want %q", i, got, want)
		}
	}
	steps, err = pl.Build([]string{"scope.yaml"}, "out")
	if err != nil || len(steps) != 4 || steps[0].Args[len(steps[0].Args)-1] != "out/mcpmap-inventory.json" {
		t.Errorf("pipeline minimal = %+v, %v", steps, err)
	}
	if FormatStep(Step{ToolName: "x", Args: []string{"a b", "", "plain"}}) != `agentsec x "a b" "" plain` {
		t.Errorf("quote formatting = %q", FormatStep(Step{ToolName: "x", Args: []string{"a b", "", "plain"}}))
	}
}

func TestExecute(t *testing.T) {
	cat, _ := Lookup("catalog")
	var progress bytes.Buffer
	var ran [][]string
	resolve := func(name string) (toolset.Resolved, bool) {
		if name != "catalog" {
			return toolset.Resolved{}, false
		}
		return toolset.Resolved{Tool: toolset.Tool{Name: name, Binary: name}, Found: true}, true
	}
	run := func(name string, args []string) int {
		ran = append(ran, append([]string{name}, args...))
		return 0
	}
	code, err := Execute(cat, []string{"cat.json", "a.json"}, "", resolve, run, &progress)
	if code != 0 || err != nil || len(ran) != 2 {
		t.Fatalf("Execute = code %d err %v ran %v", code, err, ran)
	}
	if !strings.Contains(progress.String(), "agentsec catalog import --catalog cat.json a.json") || !strings.Contains(progress.String(), "[2/2]") {
		t.Errorf("progress = %s", progress.String())
	}

	// Missing required tool fails.
	progress.Reset()
	code, err = Execute(cat, []string{"cat.json", "a.json"}, "", func(string) (toolset.Resolved, bool) {
		return toolset.Resolved{Tool: toolset.Tool{Name: "catalog"}, Found: false}, true
	}, run, &progress)
	if code != 1 || err != nil || !strings.Contains(progress.String(), "is not installed") {
		t.Errorf("missing required = code %d err %v progress=%s", code, err, progress.String())
	}

	// Failing step stops and returns its exit code.
	progress.Reset()
	calls := 0
	code, err = Execute(cat, []string{"cat.json", "a.json"}, "", resolve, func(string, []string) int {
		calls++
		return 2
	}, &progress)
	if code != 2 || err != nil || calls != 1 || !strings.Contains(progress.String(), "exit code 2") {
		t.Errorf("failing step = code %d err %v calls=%d progress=%s", code, err, calls, progress.String())
	}

	// Optional step behavior is exercised directly: missing optional is
	// skipped, while a non-zero optional step continues.
	optRecipe := Recipe{Name: "opt", Build: func([]string, string) ([]Step, error) {
		return []Step{
			{ToolName: "catalog", Args: []string{"one"}},
			{ToolName: "catalog", Args: []string{"two"}, Optional: true},
			{ToolName: "catalog", Args: []string{"three"}},
		}, nil
	}}
	progress.Reset()
	calls = 0
	code, err = Execute(optRecipe, nil, "", resolve, func(name string, args []string) int {
		calls++
		if args[0] == "two" {
			return 3
		}
		return 0
	}, &progress)
	if code != 0 || err != nil || calls != 3 || !strings.Contains(progress.String(), "optional step exited 3; continuing") {
		t.Errorf("optional failing step = code %d err %v calls=%d progress=%s", code, err, calls, progress.String())
	}
	progress.Reset()
	code, err = Execute(optRecipe, nil, "", func(name string) (toolset.Resolved, bool) {
		return toolset.Resolved{Tool: toolset.Tool{Name: name, Binary: name}, Found: name != "catalog"}, true
	}, func(string, []string) int { return 0 }, &progress)
	if code != 1 || err != nil {
		t.Errorf("missing required first step = code %d err %v", code, err)
	}
}
