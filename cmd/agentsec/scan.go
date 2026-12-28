package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/scan"
	"github.com/Amirhosseing/agentsec/internal/toolset"
	"github.com/Amirhosseing/agentsec/internal/version"
)

const scanHelp = `agentsec scan — one offline assessment across the Agent Security Stack

Usage:
  agentsec scan [path] [flags]

Runs every applicable read-only scanner on a directory and merges the findings
into one normalised report (agentsec.report/v1) or SARIF 2.1.0:
  agent-preflight   agent/MCP config preflight      (auto-discovers configs)
  preflight         self-hosted stack config check  (auto-detects adapters)
  trustgate         GitHub Actions -> AWS IAM OIDC trust audit
  preflight-detect  agent telemetry / AgentIR scan  (auto-discovers traces)
  aig               identity graph analysis         (auto-discovers snapshots)

Flags:
  --format FMT            output format: text (default), json or sarif
  --output FILE           write the formatted report to FILE instead of stdout
  --sarif-output FILE     also write a merged SARIF 2.1.0 report to FILE
  --fail-on SEV           exit 2 when findings reach SEV: critical, high (default), medium, low, info or none
  --fail-on new           only new findings (requires a baseline; same floor as high)
  --policy FILE           agentsec.policy/v1 YAML/JSON policy: per-path thresholds, allowlist/override rules (owner + expiry)
  --baseline FILE         previous agentsec.report/v1 JSON: mark findings new/existing and fail only on new findings
  --baseline-ttl DUR      record created_at/expires_at metadata in the report (e.g. 168h), for use as a baseline
  --changed-only          keep only findings in files changed since --since (plus untracked files); requires a git checkout
  --since REF             git commit/ref for --changed-only (default HEAD, i.e. working tree changes)
  --annotations           emit GitHub Actions ::error / ::warning workflow commands for findings
  --no-annotations        disable annotations even when GITHUB_ACTIONS=true
  --tools A,B             restrict scanners (default: all five)
  --require-all           fail when any selected scanner is missing (recommended for CI)
  --repo OWNER/REPO       trustgate repository identity (default: derived from .git/config origin)
  --trustgate-context FILE  trustgate context JSON (branches, environments)
  --timeout DUR           per-scanner timeout (default 2m)
  --bin-dir DIR           directory containing the AgentSec tools (same as AGENTSEC_BIN_DIR)

Exit codes: 0 clean, 2 findings at or above the effective threshold, 1 scanner/setup error.
With --policy, findings allowed by an active rule (owner + expiry) no longer count and
path rules set per-file thresholds; an explicit --fail-on overrides all policy thresholds.
Everything is offline and read-only; no scanned config is executed and no
network request is made.`

func cmdScan(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	format := "text"
	outputPath := ""
	sarifOutputPath := ""
	failOn := ""
	repo := ""
	contextPath := ""
	policyPath := ""
	baselinePath := ""
	baselineTTL := ""
	changedOnly := false
	requireAll := false
	since := ""
	annotations := false
	noAnnotations := false
	timeout := 2 * time.Minute
	var toolList []string
	var toolsSet bool
	root := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		name := a
		if idx := strings.IndexByte(a, '='); idx >= 0 && strings.HasPrefix(a, "--") {
			name = a[:idx]
		}
		switch name {
		case "-h", "--help":
			fmt.Fprintln(env.stdout, scanHelp)
			return 0
		case "--format":
			val, ok := mcpFlagValue(args, &i, "--format")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: scan: --format requires text, json or sarif")
				return 1
			}
			format = strings.ToLower(strings.TrimSpace(val))
		case "--output":
			val, ok := mcpFlagValue(args, &i, "--output")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --output requires a file path")
				return 1
			}
			outputPath = val
		case "--sarif-output":
			val, ok := mcpFlagValue(args, &i, "--sarif-output")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --sarif-output requires a file path")
				return 1
			}
			sarifOutputPath = val
		case "--fail-on":
			val, ok := mcpFlagValue(args, &i, "--fail-on")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: scan: --fail-on requires critical, high, medium, low, info or none")
				return 1
			}
			failOn = val
		case "--policy":
			val, ok := mcpFlagValue(args, &i, "--policy")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --policy requires an agentsec.policy/v1 YAML or JSON file")
				return 1
			}
			policyPath = val
		case "--annotations":
			annotations = true
		case "--no-annotations":
			noAnnotations = true
		case "--baseline-ttl":
			val, ok := mcpFlagValue(args, &i, "--baseline-ttl")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --baseline-ttl requires a positive Go duration such as 168h")
				return 1
			}
			baselineTTL = val
		case "--baseline":
			val, ok := mcpFlagValue(args, &i, "--baseline")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --baseline requires a previous report JSON file")
				return 1
			}
			baselinePath = val
		case "--require-all":
			requireAll = true
		case "--changed-only":
			changedOnly = true
		case "--since":
			val, ok := mcpFlagValue(args, &i, "--since")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --since requires a git ref or commit")
				return 1
			}
			since = strings.TrimSpace(val)
		case "--tools":
			val, ok := mcpFlagValue(args, &i, "--tools")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --tools requires a comma-separated list of scanner names")
				return 1
			}
			for _, part := range strings.Split(val, ",") {
				if t := strings.TrimSpace(part); t != "" {
					toolList = append(toolList, t)
				}
			}
			toolsSet = true
		case "--repo":
			val, ok := mcpFlagValue(args, &i, "--repo")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --repo requires OWNER/REPO")
				return 1
			}
			repo = strings.TrimSpace(val)
		case "--trustgate-context":
			val, ok := mcpFlagValue(args, &i, "--trustgate-context")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --trustgate-context requires a file path")
				return 1
			}
			contextPath = val
		case "--timeout":
			val, ok := mcpFlagValue(args, &i, "--timeout")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: scan: --timeout requires a Go duration such as 2m or 90s")
				return 1
			}
			d, err := time.ParseDuration(strings.TrimSpace(val))
			if err != nil || d <= 0 {
				fmt.Fprintf(env.stderr, "agentsec: scan: invalid --timeout %q\n", val)
				return 1
			}
			timeout = d
		case "--bin-dir":
			val, ok := mcpFlagValue(args, &i, "--bin-dir")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: scan: --bin-dir requires a directory")
				return 1
			}
			opts.BinDir = val
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(env.stderr, "agentsec: scan: unknown flag %q\n", a)
				return 1
			}
			if root != "" {
				fmt.Fprintf(env.stderr, "agentsec: scan: unexpected argument %q (only one path is accepted)\n", a)
				return 1
			}
			root = a
		}
	}
	if root == "" {
		root = "."
	}
	switch format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(env.stderr, "agentsec: scan: invalid --format %q (use text, json or sarif)\n", format)
		return 1
	}
	if strings.EqualFold(strings.TrimSpace(failOn), "new") {
		if baselinePath == "" {
			fmt.Fprintln(env.stderr, "agentsec: scan: --fail-on new requires --baseline FILE")
			return 1
		}
		failOn = "high"
	}
	if strings.TrimSpace(failOn) != "" {
		if _, err := scan.ValidateFailOn(failOn); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: scan: %v\n", err)
			return 1
		}
	}
	if toolsSet {
		if _, err := scan.ParseTools(toolList); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: scan: %v\n", err)
			return 1
		}
	}
	var baselineTTLDur time.Duration
	if baselineTTL != "" {
		d, derr := time.ParseDuration(baselineTTL)
		if derr != nil || d <= 0 {
			fmt.Fprintf(env.stderr, "agentsec: scan: invalid --baseline-ttl %q (use a positive Go duration such as 168h)\n", baselineTTL)
			return 1
		}
		baselineTTLDur = d
	}
	if since != "" && !changedOnly {
		fmt.Fprintln(env.stderr, "agentsec: scan: --since requires --changed-only")
		return 1
	}
	if opts.BinDir == "" {
		opts.BinDir = os.Getenv("AGENTSEC_BIN_DIR")
	}
	resolve := func(name string) (toolset.Resolved, bool) {
		t, ok := toolset.Lookup(name)
		if !ok {
			return toolset.Resolved{}, false
		}
		return toolset.Resolve(t, opts), true
	}
	execFn := func(ctx context.Context, res toolset.Resolved, stepArgs []string, dir string) (string, string, int) {
		return toolset.CaptureContext(ctx, res, stepArgs, dir)
	}
	report, err := scan.Run(context.Background(), scan.Options{
		Root:             root,
		FailOn:           failOn,
		Tools:            toolList,
		Repo:             repo,
		TrustgateContext: contextPath,
		Version:          version.Version,
		Timeout:          timeout,
		Resolve:          resolve,
		Exec:             execFn,
		BaselineFile:     baselinePath,
		BaselineTTL:      baselineTTLDur,
		RequireAll:       requireAll,
		ChangedOnly:      changedOnly,
		Since:            since,
		PolicyFile:       policyPath,
	})
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: scan: %v\n", err)
		return 1
	}
	var primary []byte
	switch format {
	case "json":
		primary, _ = json.MarshalIndent(report, "", "  ")
		primary = append(primary, '\n')
	case "sarif":
		primary, _ = json.MarshalIndent(scan.SARIF(report), "", "  ")
		primary = append(primary, '\n')
	default:
		primary = []byte(scan.Text(report))
	}
	if outputPath != "" {
		if err := os.WriteFile(outputPath, primary, 0o644); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: scan: write report: %v\n", err)
			return 1
		}
		fmt.Fprintf(env.stdout, "%s\nreport written to %s\n", scan.OneLine(report), outputPath)
	} else {
		_, _ = env.stdout.Write(primary)
	}
	if sarifOutputPath != "" {
		sarifBytes, _ := json.MarshalIndent(scan.SARIF(report), "", "  ")
		sarifBytes = append(sarifBytes, '\n')
		if err := os.WriteFile(sarifOutputPath, sarifBytes, 0o644); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: scan: write SARIF: %v\n", err)
			return 1
		}
		fmt.Fprintf(env.stderr, "agentsec: scan: SARIF written to %s\n", sarifOutputPath)
	}
	wantAnnotations := annotations
	if noAnnotations {
		wantAnnotations = false
	} else if !wantAnnotations && strings.EqualFold(os.Getenv("GITHUB_ACTIONS"), "true") {
		wantAnnotations = true
	}
	if wantAnnotations {
		if text := scan.Annotations(report); text != "" {
			fmt.Fprint(env.stderr, text)
		}
	}
	return report.Summary.ExitCode
}
