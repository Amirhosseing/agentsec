// Package recipes implements documented cross-tool workflows executed through
// the normal agentsec passthrough runner.
package recipes

import (
	"fmt"
	"io"
	"strings"

	"github.com/Amirhosseing/agentsec/internal/toolset"
)

// Step is one tool invocation in a recipe. It is printed before execution.
type Step struct {
	ToolName string
	Args     []string
	Optional bool // continue if the tool binary is missing (not if it fails)
}

// Recipe is a named multi-step workflow.
type Recipe struct {
	Name        string
	Description string
	// Build returns the steps for the given positional args and outDir.
	Build func(args []string, outDir string) ([]Step, error)
}

// Resolver resolves a managed tool by name.
type Resolver func(name string) (toolset.Resolved, bool)

// Runner executes one step and returns its exit code (streams are wired).
type Runner func(toolName string, args []string) int

// Registry lists all recipes in display order.
var Registry = []Recipe{
	{
		Name:        "catalog",
		Description: "Import artifacts (MCPMap inventory, AIG snapshot, agent-preflight report, ...) into a catalog, then print catalog stats",
		Build: func(args []string, outDir string) ([]Step, error) {
			if len(args) < 1 {
				return nil, fmt.Errorf("usage: agentsec run catalog <catalog.json> <artifact...>")
			}
			catalogPath := args[0]
			artifacts := args[1:]
			if len(artifacts) < 1 {
				return nil, fmt.Errorf("usage: agentsec run catalog <catalog.json> <artifact...> (at least one artifact is required)")
			}
			imp := append([]string{"import", "--catalog", catalogPath}, artifacts...)
			return []Step{
				{ToolName: "catalog", Args: imp},
				{ToolName: "catalog", Args: []string{"stats", "--catalog", catalogPath}},
			}, nil
		},
	},
	{
		Name:        "incident",
		Description: "Verify an AgentIR case, analyze it (report + JSONL timeline) and export an OCSF findings file",
		Build: func(args []string, outDir string) ([]Step, error) {
			if len(args) != 1 {
				return nil, fmt.Errorf("usage: agentsec run incident <agentir-case-dir> [--out-dir DIR]")
			}
			caseDir := args[0]
			if strings.TrimSpace(outDir) == "" {
				return nil, fmt.Errorf("--out-dir DIR is required for incident (report.json, timeline.jsonl and findings.ocsf.json are written there)")
			}
			trimmed := strings.TrimRight(outDir, "/\\")
			return []Step{
				{ToolName: "agentir", Args: []string{"verify", caseDir}},
				{ToolName: "agentir", Args: []string{"analyze", caseDir, "--fail-on", "none", "--out", "json", "--output", trimmed + "/report.json"}},
				{ToolName: "agentir", Args: []string{"analyze", caseDir, "--fail-on", "none", "--out", "jsonl", "--output", trimmed + "/timeline.jsonl"}},
				{ToolName: "agentir", Args: []string{"analyze", caseDir, "--fail-on", "none", "--out", "ocsf", "--output", trimmed + "/findings.ocsf.json"}},
			}, nil
		},
	},
	{
		Name:        "pipeline",
		Description: "Plan an MCPMap inventory, build an AIG snapshot from it, import both into a catalog and print stats",
		Build: func(args []string, outDir string) ([]Step, error) {
			if len(args) < 1 || len(args) > 2 {
				return nil, fmt.Errorf("usage: agentsec run pipeline <mcpmap-scope> [passive-fixture] --out-dir DIR")
			}
			if strings.TrimSpace(outDir) == "" {
				return nil, fmt.Errorf("--out-dir DIR is required for pipeline (mcpmap-inventory.json, snapshot.json and catalog.json are written there)")
			}
			scope := args[0]
			trimmed := strings.TrimRight(outDir, "/\\")
			inventory := trimmed + "/mcpmap-inventory.json"
			snapshot := trimmed + "/snapshot.json"
			catalog := trimmed + "/catalog.json"
			planArgs := []string{"plan", "--scope", scope, "--save-inventory", inventory}
			if len(args) == 2 && args[1] != "" && args[1] != "-" {
				planArgs = append(planArgs, "--passive-fixture", args[1])
			}
			return []Step{
				{ToolName: "mcpmap", Args: planArgs},
				{ToolName: "aig", Args: []string{"build", "--mcpmap", inventory, "-o", snapshot}},
				{ToolName: "catalog", Args: []string{"import", "--catalog", catalog, inventory, snapshot}},
				{ToolName: "catalog", Args: []string{"stats", "--catalog", catalog}},
			}, nil
		},
	},
	{
		Name:        "validate-preflight",
		Description: "Run agent-preflight check on a path and optionally show catalog stats for an existing catalog",
		Build: func(args []string, outDir string) ([]Step, error) {
			if len(args) < 1 {
				return nil, fmt.Errorf("usage: agentsec run validate-preflight <path> [catalog.json]")
			}
			path := args[0]
			steps := []Step{{ToolName: "agent-preflight", Args: []string{"check", "-path", path}}}
			if len(args) >= 2 && args[1] != "" && args[1] != "-" {
				steps = append(steps, Step{ToolName: "catalog", Args: []string{"stats", "--catalog", args[1]}})
			}
			return steps, nil
		},
	},
}

// Lookup finds a recipe by name.
func Lookup(name string) (Recipe, bool) {
	for _, r := range Registry {
		if strings.EqualFold(r.Name, name) {
			return r, true
		}
	}
	return Recipe{}, false
}

// Execute runs a recipe's steps in order, printing each command line to the
// progress writer. Optional steps whose tool is missing are skipped; a
// non-zero exit from a required step stops the recipe and returns that code.
func Execute(r Recipe, args []string, outDir string, resolve Resolver, run Runner, progress io.Writer) (int, error) {
	steps, err := r.Build(args, outDir)
	if err != nil {
		return 1, err
	}
	for i, step := range steps {
		res, ok := resolve(step.ToolName)
		fmt.Fprintf(progress, "[%d/%d] %s\n", i+1, len(steps), FormatStep(step))
		if !ok || !res.Found {
			if step.Optional {
				fmt.Fprintf(progress, "  skipped: %s is not installed\n", step.ToolName)
				continue
			}
			fmt.Fprintf(progress, "  error: %s is not installed\n", step.ToolName)
			return 1, nil
		}
		code := run(step.ToolName, step.Args)
		if code != 0 && !step.Optional {
			fmt.Fprintf(progress, "  step failed with exit code %d\n", code)
			return code, nil
		}
		if code != 0 {
			fmt.Fprintf(progress, "  optional step exited %d; continuing\n", code)
		}
	}
	return 0, nil
}

// FormatStep renders a step as a printable command line.
func FormatStep(step Step) string {
	args := []string{"agentsec", step.ToolName}
	for _, a := range step.Args {
		args = append(args, quoteArg(a))
	}
	return strings.Join(args, " ")
}

func quoteArg(a string) string {
	if a == "" {
		return `""`
	}
	if strings.ContainsAny(a, " \t\"'\\$&|<>()[]{}*?~`") {
		return `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
	}
	return a
}
