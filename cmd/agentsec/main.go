// Command agentsec is the unified CLI for the Agent Security Stack. It
// dispatches subcommands to the eight focused tool binaries bundled beside it
// (or found via AGENTSEC_BIN_DIR / PATH) and adds tool discovery, an aggregated
// doctor and a few documented multi-tool recipes.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Amirhosseing/agentsec/internal/recipes"
	"github.com/Amirhosseing/agentsec/internal/toolset"
	"github.com/Amirhosseing/agentsec/internal/version"
)

const usageText = `agentsec — one CLI for the Agent Security Stack

Usage:
  agentsec <tool> [args...]          Run a managed tool with passthrough args and exit code
  agentsec tools [--json]            List managed tools, resolved paths, sources and versions
  agentsec doctor [--json] [--require-all]
                                     Run every available tool's offline doctor self-test
  agentsec run <recipe> [args...]    Run a documented multi-tool recipe (use --help to list)
  agentsec scan [path] [flags]       Run every applicable offline scanner and merge findings (text/JSON/SARIF)
  agentsec verify [bundle-dir]       Verify bundle files against sbom.cdx.json (offline SHA-256 + size)
  agentsec init [dir] [--force]      Scaffold .agentsec config, tokens, policy and a GitHub workflow
  agentsec baseline <subcmd>         Create, inspect, compare, expire, prune or clear the scan baseline
  agentsec mcp serve [flags]         Serve the stack as an MCP server (stdio or Streamable HTTP)
  agentsec web [flags]               Serve the browser GUI and JSON API (default http://127.0.0.1:8080/)
  agentsec tui [--workspace DIR]     Interactive terminal dashboard (tools, doctor, scan, policy)
  agentsec completion <shell>        Print shell completion script (bash, zsh, fish, powershell)
  agentsec version [--json]
  agentsec help

Managed tools:
`

const toolsHelp = `  catalog          Agent Catalog       merged agents / MCP servers / skills registry
  mcpmap           MCPMap              authorized external MCP/A2A endpoint discovery
  aig              Agent Identity Graph
  agentir          AgentIR             offline DFIR for coding agents
  trustgate        TrustGate           CI-to-cloud OIDC trust auditor
  preflight-detect Preflight Detect    agent/MCP detection rules and replay
  agent-preflight  Agent Preflight     zero-execution agent/MCP config preflight
  preflight        Preflight           self-hosted security stack config preflight

Aliases: agent-catalog -> catalog, detect -> preflight-detect, agent-identity-graph -> aig

Binary lookup order:
  1. --bin-dir or AGENTSEC_BIN_DIR
  2. the directory containing the agentsec executable (release bundle layout)
  3. PATH
Tools receive stdin/stdout/stderr and their exit code is returned unchanged.
AgentSec never uses a shell.
`

type cliEnv struct {
	stdin    io.Reader
	stdout   io.Writer
	stderr   io.Writer
	selfDir  string
	lookPath func(string) (string, error)
	goos     string
	binDir   string
}

func main() {
	os.Exit(runWith(os.Args[1:], cliEnv{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWith(args, cliEnv{stdin: stdin, stdout: stdout, stderr: stderr})
}

func runWith(args []string, env cliEnv) int {
	if env.stdout == nil {
		env.stdout = os.Stdout
	}
	if env.stderr == nil {
		env.stderr = os.Stderr
	}
	if len(args) == 0 {
		fmt.Fprint(env.stdout, usageText+toolsHelp)
		return 0
	}
	// Global --bin-dir is accepted before the subcommand for convenience:
	// `agentsec --bin-dir DIR mcpmap ...`; the env var is the documented form.
	binDir := strings.TrimSpace(env.binDir)
	if binDir == "" {
		binDir = strings.TrimSpace(os.Getenv("AGENTSEC_BIN_DIR"))
	}
	if len(args) >= 2 && args[0] == "--bin-dir" {
		binDir = args[1]
		args = args[2:]
		if len(args) == 0 {
			fmt.Fprint(env.stdout, usageText+toolsHelp)
			return 0
		}
	}
	opts := toolset.ResolveOptions{BinDir: binDir, SelfDir: env.selfDir, LookPath: env.lookPath, GOOS: env.goos}
	head := strings.ToLower(args[0])
	rest := args[1:]
	switch head {
	case "help", "-h", "--help":
		fmt.Fprint(env.stdout, usageText+toolsHelp)
		return 0
	case "version", "--version", "-v":
		return cmdVersion(env, rest)
	case "tools":
		return cmdTools(env, opts, rest)
	case "doctor":
		return cmdDoctor(env, opts, rest)
	case "run":
		return cmdRun(env, opts, rest)
	case "scan":
		return cmdScan(env, opts, rest)
	case "verify":
		return cmdVerify(env, rest)
	case "init":
		return cmdInit(env, rest)
	case "baseline":
		return cmdBaseline(env, opts, rest)
	case "mcp":
		return cmdMCP(env, opts, rest)
	case "web":
		return cmdWeb(env, opts, rest)
	case "tui":
		return cmdTUI(env, opts, rest)
	case "completion", "completions":
		return cmdCompletion(env, rest)
	}
	tool, ok := toolset.Lookup(head)
	if !ok {
		fmt.Fprintf(env.stderr, "agentsec: unknown command or tool %q\n\n%s%s", args[0], usageText, toolsHelp)
		return 1
	}
	// Support --bin-dir after the tool name as well: `agentsec catalog --bin-dir D list ...`
	if len(rest) >= 2 && rest[0] == "--bin-dir" {
		opts.BinDir = rest[1]
		rest = rest[2:]
	}
	res := toolset.Resolve(tool, opts)
	return toolset.Run(res, rest, toolset.Streams{Stdin: env.stdin, Stdout: env.stdout, Stderr: env.stderr})
}

func cmdVersion(env cliEnv, args []string) int {
	asJSON := len(args) > 0 && args[0] == "--json"
	if asJSON {
		b, _ := json.MarshalIndent(map[string]string{"name": "agentsec", "version": version.Version, "commit": version.Commit, "date": version.Date}, "", "  ")
		fmt.Fprintln(env.stdout, string(b))
		return 0
	}
	fmt.Fprintf(env.stdout, "agentsec %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
	return 0
}

func cmdTools(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	asJSON := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--bin-dir" && i+1 < len(args):
			opts.BinDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--bin-dir="):
			opts.BinDir = strings.TrimPrefix(a, "--bin-dir=")
		case a == "-h" || a == "--help":
			fmt.Fprintln(env.stdout, "Usage: agentsec tools [--json] [--bin-dir DIR]")
			return 0
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(env.stderr, "agentsec: unknown flag %q\n", a)
			return 1
		default:
			fmt.Fprintf(env.stderr, "agentsec: tools takes no positional arguments (got %q)\n", a)
			return 1
		}
	}
	if opts.BinDir == "" {
		opts.BinDir = os.Getenv("AGENTSEC_BIN_DIR")
	}
	res := toolset.ResolveAll(opts)
	type row struct {
		Name        string   `json:"name"`
		DisplayName string   `json:"display_name"`
		Binary      string   `json:"binary"`
		Found       bool     `json:"found"`
		Path        string   `json:"path,omitempty"`
		Source      string   `json:"source,omitempty"`
		Version     string   `json:"version,omitempty"`
		Aliases     []string `json:"aliases,omitempty"`
		Homepage    string   `json:"homepage"`
	}
	found := 0
	rows := make([]row, 0, len(res))
	for _, r := range res {
		v := ""
		if r.Found {
			found++
			v = toolset.VersionOutput(r)
		}
		rows = append(rows, row{
			Name: r.Tool.Name, DisplayName: r.Tool.DisplayName, Binary: toolset.BinaryName(r.Tool),
			Found: r.Found, Path: r.Path, Source: r.Source, Version: v, Aliases: r.Tool.Aliases, Homepage: r.Tool.Homepage,
		})
	}
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{"tools": rows, "found": found, "total": len(rows)}, "", "  ")
		fmt.Fprintln(env.stdout, string(b))
		return 0
	}
	fmt.Fprintf(env.stdout, "AgentSec %s — %d/%d tools available\n\n", version.Version, found, len(rows))
	for _, r := range rows {
		status := "MISSING"
		detail := ""
		if r.Found {
			ver := r.Version
			if ver == "" {
				ver = "version unknown"
			}
			status = "ok"
			detail = fmt.Sprintf("%s (%s, %s)", r.Path, r.Source, ver)
		}
		fmt.Fprintf(env.stdout, "  %-17s %-24s %-7s %s\n", r.Name, r.DisplayName, status, detail)
	}
	if found == 0 {
		fmt.Fprintln(env.stdout, "\nNo tools found. Install the release bundle, place binaries next to agentsec, set AGENTSEC_BIN_DIR, or install tools on PATH.")
	}
	return 0
}

type doctorResult struct {
	Name   string `json:"name"`
	Binary string `json:"binary"`
	Status string `json:"status"` // ok | failed | missing | skipped
	Exit   int    `json:"exit_code,omitempty"`
	Path   string `json:"path,omitempty"`
	Source string `json:"source,omitempty"`
	Tail   string `json:"output_tail,omitempty"`
}

func cmdDoctor(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	asJSON, requireAll := false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--require-all":
			requireAll = true
		case a == "--bin-dir" && i+1 < len(args):
			opts.BinDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--bin-dir="):
			opts.BinDir = strings.TrimPrefix(a, "--bin-dir=")
		case a == "-h" || a == "--help":
			fmt.Fprintln(env.stdout, "Usage: agentsec doctor [--json] [--require-all] [--bin-dir DIR]")
			return 0
		default:
			fmt.Fprintf(env.stderr, "agentsec: doctor: unexpected argument %q\n", a)
			return 1
		}
	}
	if opts.BinDir == "" {
		opts.BinDir = os.Getenv("AGENTSEC_BIN_DIR")
	}
	res := toolset.ResolveAll(opts)
	results := make([]doctorResult, 0, len(res))
	failed, missing, passed := 0, 0, 0
	for _, r := range res {
		dr := doctorResult{Name: r.Tool.Name, Binary: toolset.BinaryName(r.Tool), Path: r.Path, Source: r.Source}
		if !r.Found {
			dr.Status = "missing"
			missing++
			results = append(results, dr)
			continue
		}
		out, errOut, code := toolset.Capture(r, toolset.DoctorArgs(r.Tool, toolset.DataDir(r)))
		combined := strings.TrimSpace(out + errOut)
		dr.Exit = code
		dr.Status = "ok"
		if code != 0 {
			dr.Status = "failed"
			failed++
			dr.Tail = lastLines(combined, 12)
		} else {
			passed++
		}
		results = append(results, dr)
	}
	ok := failed == 0 && (!requireAll || missing == 0)
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"schema": "agentsec.doctor/v1", "version": version.Version, "ok": ok,
			"passed": passed, "failed": failed, "missing": missing, "total": len(results), "tools": results,
		}, "", "  ")
		fmt.Fprintln(env.stdout, string(b))
		if !ok {
			return 1
		}
		return 0
	}
	fmt.Fprintf(env.stdout, "AgentSec doctor %s\n\n", version.Version)
	for _, r := range results {
		label := strings.ToUpper(r.Status)
		line := fmt.Sprintf("  %-17s %-8s", r.Name, label)
		if r.Path != "" {
			line += fmt.Sprintf(" %s (%s)", r.Path, r.Source)
		}
		fmt.Fprintln(env.stdout, line)
		if r.Tail != "" {
			for _, l := range strings.Split(r.Tail, "\n") {
				fmt.Fprintln(env.stdout, "      "+l)
			}
		}
	}
	fmt.Fprintf(env.stdout, "\npassed=%d failed=%d missing=%d total=%d\n", passed, failed, missing, len(results))
	if ok {
		fmt.Fprintln(env.stdout, "status: OK")
		return 0
	}
	if failed > 0 {
		fmt.Fprintln(env.stdout, "status: FAILED (one or more tool doctor self-tests failed)")
	} else {
		fmt.Fprintln(env.stdout, "status: FAILED (missing tools with --require-all)")
	}
	return 1
}

func lastLines(s string, n int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func cmdRun(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(env.stdout, "Usage: agentsec run <recipe> [args...] [--out-dir DIR] [--bin-dir DIR]")
		fmt.Fprintln(env.stdout, "\nRecipes:")
		for _, r := range recipes.Registry {
			fmt.Fprintf(env.stdout, "  %-20s %s\n", r.Name, r.Description)
		}
		fmt.Fprintln(env.stdout, "\nEach step is printed as it runs; tool streams and exit codes pass through unchanged.")
		if len(args) == 0 {
			return 1
		}
		return 0
	}
	name := args[0]
	recipe, ok := recipes.Lookup(name)
	if !ok {
		fmt.Fprintf(env.stderr, "agentsec: unknown recipe %q\n", name)
		fmt.Fprintln(env.stderr, "Available recipes: catalog, incident, validate-preflight, pipeline")
		return 1
	}
	rest := args[1:]
	outDir := ""
	var pos []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--out-dir" && i+1 < len(rest):
			outDir = rest[i+1]
			i++
		case strings.HasPrefix(a, "--out-dir="):
			outDir = strings.TrimPrefix(a, "--out-dir=")
		case a == "--bin-dir" && i+1 < len(rest):
			opts.BinDir = rest[i+1]
			i++
		case strings.HasPrefix(a, "--bin-dir="):
			opts.BinDir = strings.TrimPrefix(a, "--bin-dir=")
		case a == "-h" || a == "--help":
			fmt.Fprintf(env.stdout, "Recipe %s: %s\n", recipe.Name, recipe.Description)
			return 0
		default:
			pos = append(pos, a)
		}
	}
	if opts.BinDir == "" {
		opts.BinDir = os.Getenv("AGENTSEC_BIN_DIR")
	}
	resolve := func(toolName string) (toolset.Resolved, bool) {
		t, ok := toolset.Lookup(toolName)
		if !ok {
			return toolset.Resolved{}, false
		}
		return toolset.Resolve(t, opts), true
	}
	runStep := func(toolName string, stepArgs []string) int {
		res, ok := resolve(toolName)
		if !ok {
			return 1
		}
		return toolset.Run(res, stepArgs, toolset.Streams{Stdin: env.stdin, Stdout: env.stdout, Stderr: env.stderr})
	}
	code, err := recipes.Execute(recipe, pos, outDir, resolve, runStep, env.stderr)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: %v\n", err)
		return 1
	}
	return code
}
