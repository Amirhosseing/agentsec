package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/policy"
	"github.com/Amirhosseing/agentsec/internal/toolset"
	"github.com/Amirhosseing/agentsec/internal/version"
)

const tuiHelp = `agentsec tui — interactive terminal dashboard

Usage:
  agentsec tui [--workspace DIR] [--bin-dir DIR]

Shows the AgentSec version, how many managed tools are available and the active
scan policy, then offers a small menu:
  1  tools    list managed tools, resolved paths, sources and versions
  2  doctor   run every available tool's offline self-test
  3  scan     run the unified offline scan on the workspace
  4  policy   show .agentsec/policy.yml (rules, owners, expiries, path thresholds)
  q  quit

The dashboard is line-oriented (no raw terminal mode), so it works over SSH,
in CI transcripts and on Windows PowerShell alike.`

func cmdTUI(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	workspace := "."
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			fmt.Fprintln(env.stdout, tuiHelp)
			return 0
		case a == "--workspace":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				fmt.Fprintln(env.stderr, "agentsec: tui: --workspace requires a directory")
				return 1
			}
			workspace = args[i+1]
			i++
		case strings.HasPrefix(a, "--workspace="):
			workspace = strings.TrimPrefix(a, "--workspace=")
		case a == "--bin-dir":
			if i+1 >= len(args) {
				fmt.Fprintln(env.stderr, "agentsec: tui: --bin-dir requires a directory")
				return 1
			}
			opts.BinDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--bin-dir="):
			opts.BinDir = strings.TrimPrefix(a, "--bin-dir=")
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(env.stderr, "agentsec: tui: unknown flag %q\n", a)
			return 1
		default:
			fmt.Fprintf(env.stderr, "agentsec: tui: unexpected argument %q (use --workspace DIR)\n", a)
			return 1
		}
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: tui: %v\n", err)
		return 1
	}
	if info, serr := os.Stat(abs); serr != nil || !info.IsDir() {
		fmt.Fprintf(env.stderr, "agentsec: tui: workspace %q is not a directory\n", workspace)
		return 1
	}
	if opts.BinDir == "" {
		opts.BinDir = os.Getenv("AGENTSEC_BIN_DIR")
	}

	scanner := bufio.NewScanner(env.stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for {
		printTUIDashboard(env, opts, abs)
		fmt.Fprint(env.stdout, "\nChoose: [1] tools  [2] doctor  [3] scan  [4] policy  [q] quit\nagentsec> ")
		if !scanner.Scan() {
			fmt.Fprintln(env.stdout)
			return 0
		}
		choice := strings.ToLower(strings.TrimSpace(scanner.Text()))
		fmt.Fprintln(env.stdout)
		switch choice {
		case "1":
			cmdTools(env, opts, nil)
		case "2":
			cmdDoctor(env, opts, nil)
		case "3":
			code := cmdScan(env, opts, []string{abs})
			fmt.Fprintf(env.stdout, "\nscan finished with exit code %d\n", code)
		case "4":
			showTUIPolicy(env, abs, time.Now())
		case "q", "quit", "exit":
			return 0
		case "":
			// Ignore blank lines and show the menu again.
		default:
			fmt.Fprintf(env.stdout, "unknown choice %q (use 1, 2, 3, 4 or q)\n", choice)
		}
	}
}

func printTUIDashboard(env cliEnv, opts toolset.ResolveOptions, workspace string) {
	res := toolset.ResolveAll(opts)
	found := 0
	for _, r := range res {
		if r.Found {
			found++
		}
	}
	fmt.Fprintf(env.stdout, "\nAgentSec %s TUI — workspace: %s\n", version.Version, workspace)
	binDir := opts.BinDir
	if binDir == "" {
		binDir = "bundle/PATH lookup"
	}
	fmt.Fprintf(env.stdout, "tools: %d/%d available (lookup: %s)\n", found, len(res), binDir)
	policyPath := filepath.Join(workspace, filepath.FromSlash(policy.DefaultRelPath))
	if _, serr := os.Stat(policyPath); os.IsNotExist(serr) {
		fmt.Fprintln(env.stdout, "policy: none (.agentsec/policy.yml not found; run `agentsec init` to scaffold one)")
		return
	}
	if pol, err := policy.Load(policyPath); err == nil {
		expired := len(pol.ExpiredRuleIDs(time.Now()))
		failOn := pol.FailOn
		if failOn == "" {
			failOn = "high (default)"
		}
		fmt.Fprintf(env.stdout, "policy: .agentsec/policy.yml (fail_on %s, %d rule(s), %d path rule(s), %d expired)\n",
			failOn, len(pol.Rules), len(pol.Paths), expired)
	} else {
		fmt.Fprintf(env.stdout, "policy: invalid (%v)\n", err)
	}
}

func showTUIPolicy(env cliEnv, workspace string, now time.Time) {
	policyPath := filepath.Join(workspace, filepath.FromSlash(policy.DefaultRelPath))
	if _, serr := os.Stat(policyPath); os.IsNotExist(serr) {
		fmt.Fprintln(env.stdout, "No policy found at .agentsec/policy.yml. Run `agentsec init` or create one; see docs/policy.md.")
		return
	}
	pol, err := policy.Load(policyPath)
	if err != nil {
		fmt.Fprintf(env.stdout, "Policy error: %v\n", err)
		return
	}
	failOn := pol.FailOn
	if failOn == "" {
		failOn = "high (default)"
	}
	fmt.Fprintf(env.stdout, "Policy .agentsec/policy.yml — %s, fail_on %s\n", pol.Version, failOn)
	if len(pol.Paths) > 0 {
		fmt.Fprintln(env.stdout, "path thresholds (first match wins):")
		for _, pr := range pol.Paths {
			line := fmt.Sprintf("  - %s -> fail_on %s", pr.Pattern, pr.FailOn)
			if len(pr.Tools) > 0 {
				line += " (tools: " + strings.Join(pr.Tools, ", ") + ")"
			}
			fmt.Fprintln(env.stdout, line)
		}
	}
	if len(pol.Rules) == 0 {
		fmt.Fprintln(env.stdout, "rules: none")
		return
	}
	fmt.Fprintln(env.stdout, "rules:")
	for _, r := range pol.Rules {
		parts := []string{}
		if r.Tool != "" {
			parts = append(parts, "tool="+r.Tool)
		}
		if r.RuleID != "" {
			parts = append(parts, "rule_id="+r.RuleID)
		}
		if r.Path != "" {
			parts = append(parts, "path="+r.Path)
		}
		action := "allow"
		if r.Severity != "" {
			action = "override severity=" + r.Severity
		}
		status := "active"
		if !policy.RuleActive(r, now) {
			status = "EXPIRED"
		}
		fmt.Fprintf(env.stdout, "  - %s [%s] %s owner=%s expires=%s (%s)\n", r.ID, action, strings.Join(parts, " "), r.Owner, r.Expires, status)
		if r.Reason != "" {
			fmt.Fprintf(env.stdout, "      reason: %s\n", r.Reason)
		}
	}
}
