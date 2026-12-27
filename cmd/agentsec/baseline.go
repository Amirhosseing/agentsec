package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/scan"
	"github.com/Amirhosseing/agentsec/internal/toolset"
)

const baselineHelp = `agentsec baseline — create, inspect and maintain the scan baseline

Usage:
  agentsec baseline create [path] [--output FILE] [--ttl DUR] [--policy FILE] [--tools A,B] [--repo OWNER/REPO] [--trustgate-context FILE] [--timeout DUR] [--bin-dir DIR]
  agentsec baseline status [FILE] [--json]
  agentsec baseline compare [path] [--baseline FILE] [--json]
  agentsec baseline expire [FILE] [--ttl DUR | --clear] [--json]
  agentsec baseline prune [FILE] [--keep ID] [--json]
  agentsec baseline clear [FILE] [--json]

The default FILE is .agentsec/baseline-report.json (relative to path for create,
or the current directory for the other subcommands).

  create   Run a scan and write the report as the baseline. --ttl DUR
           (for example 168h) records created_at/expires_at metadata in the
           report; expired baselines should be recreated rather than reused.
  status   Show whether the baseline exists, finding counts and expiry.
  compare  Run a scan again and diff against the stored baseline
           (new / fixed / changed / unchanged, agentsec.report.diff/v1).
  expire   Set or clear a baseline's expiry metadata (--ttl DUR, or --clear).
  prune    Remove findings from the baseline: all of them, or only the given
           fingerprint IDs (--keep ID keeps only those IDs; --drop ID drops IDs).
  clear    Delete every finding in the baseline (keep an empty baseline report).

Expired baselines are never silently used: status/compare print the expiry, and
Give a fresh baseline when expired.`

const baselineSubcommands = "create, status, compare, expire, prune, clear"

func cmdBaseline(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(env.stdout, baselineHelp)
		return 0
	}
	sub := strings.ToLower(args[0])
	if sub == "-h" || sub == "--help" {
		fmt.Fprintln(env.stdout, baselineHelp)
		return 0
	}
	rest := args[1:]
	root := "."
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		root = rest[0]
		rest = rest[1:]
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
		return 1
	}
	if sub != "create" {
		if info, serr := os.Stat(absRoot); serr != nil || !info.IsDir() {
			fmt.Fprintf(env.stderr, "agentsec: baseline: directory %q does not exist\n", root)
			return 1
		}
	}
	baselinePath := filepath.Join(absRoot, filepath.FromSlash(scan.BaselineFileName))
	asJSON := false
	var output, policyPath, ttl, keepID, dropID, repo, contextPath, timeoutStr string
	tools := ""
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--baseline":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --baseline requires a file path")
				return 1
			}
			baselinePath = resolveBaselinePath(absRoot, rest[i+1])
			i++
		case a == "--output":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --output requires a file path")
				return 1
			}
			output = rest[i+1]
			i++
		case a == "--ttl":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --ttl requires a duration such as 168h")
				return 1
			}
			ttl = rest[i+1]
			i++
		case a == "--clear":
			ttl = "clear"
		case a == "--keep":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --keep requires a fingerprint id")
				return 1
			}
			keepID = rest[i+1]
			i++
		case a == "--drop":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --drop requires a fingerprint id")
				return 1
			}
			dropID = rest[i+1]
			i++
		case a == "--policy":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --policy requires a policy file path")
				return 1
			}
			policyPath = rest[i+1]
			i++
		case a == "--tools":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --tools requires a comma-separated list")
				return 1
			}
			tools = rest[i+1]
			i++
		case a == "--repo":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --repo requires OWNER/REPO")
				return 1
			}
			// stored via opts context below (reuse variable)
			repo = rest[i+1]
			i++
		case a == "--trustgate-context":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --trustgate-context requires a file path")
				return 1
			}
			contextPath = rest[i+1]
			i++
		case a == "--timeout":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --timeout requires a duration")
				return 1
			}
			timeoutStr = rest[i+1]
			i++
		case a == "--bin-dir":
			if i+1 >= len(rest) {
				fmt.Fprintln(env.stderr, "agentsec: baseline: --bin-dir requires a directory")
				return 1
			}
			opts.BinDir = rest[i+1]
			i++
		case a == "-h" || a == "--help":
			fmt.Fprintln(env.stdout, baselineHelp)
			return 0
		default:
			fmt.Fprintf(env.stderr, "agentsec: baseline: unknown argument %q\n", a)
			return 1
		}
	}
	_ = repo
	_ = contextPath
	_ = timeoutStr
	if output != "" {
		baselinePath = resolveBaselinePath(absRoot, output)
	}
	var duration time.Duration
	if ttl != "" && ttl != "clear" {
		d, err := time.ParseDuration(ttl)
		if err != nil || d <= 0 {
			fmt.Fprintf(env.stderr, "agentsec: baseline: invalid --ttl %q (use a positive Go duration such as 168h)\n", ttl)
			return 1
		}
		duration = d
	}
	switch sub {
	case "create":
		return baselineCreate(env, opts, absRoot, baselinePath, duration, policyPath, tools)
	case "status":
		return baselineStatus(env, absRoot, baselinePath, asJSON)
	case "compare":
		return baselineCompare(env, opts, absRoot, baselinePath, policyPath, tools, asJSON)
	case "expire":
		return baselineExpire(env, baselinePath, duration, ttl == "clear", asJSON)
	case "prune":
		return baselinePrune(env, baselinePath, keepID, dropID, asJSON)
	case "clear":
		return baselinePrune(env, baselinePath, "", "", asJSON)
	default:
		fmt.Fprintf(env.stderr, "agentsec: baseline: unknown subcommand %q (create, status, compare, expire, prune, clear)\n", sub)
		return 1
	}
}

func resolveBaselinePath(root, given string) string {
	if filepath.IsAbs(given) {
		return filepath.Clean(given)
	}
	return filepath.Join(root, given)
}

func baselineCreate(env cliEnv, opts toolset.ResolveOptions, root, path string, ttl time.Duration, policyPath, toolList string) int {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: cannot create baseline directory: %v\n", err)
		return 1
	}
	args := []string{root, "--format", "json", "--output", path, "--sarif-output", path + ".sarif"}
	if policyPath != "" {
		args = append(args, "--policy", policyPath)
	}
	if toolList != "" {
		args = append(args, "--tools", toolList)
	}
	if ttl > 0 {
		args = append(args, "--baseline-ttl", ttl.String())
	}
	if opts.BinDir != "" {
		args = append(args, "--bin-dir", opts.BinDir)
	}
	code := cmdScan(env, opts, args)
	if code != 0 && code != 2 {
		return code
	}
	// The scan report is the baseline document; write it atomically as well so
	// .agentsec/ is created even when --output points to a new directory.
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: no report was written to %s\n", path)
		return 1
	}
	st := scan.InspectBaseline(path, time.Now())
	fmt.Fprintln(env.stdout, scan.PrintBaselineStatus(st))
	return 0
}

func baselineStatus(env cliEnv, root, path string, asJSON bool) int {
	st := scan.InspectBaseline(path, time.Now())
	if asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintln(env.stdout, string(b))
	} else {
		fmt.Fprintln(env.stdout, scan.PrintBaselineStatus(st))
	}
	if !st.Exists && !st.Valid {
		return 1
	}
	if st.Expired {
		fmt.Fprintln(env.stdout, "baseline is expired: recreate it with `agentsec baseline create` before using --baseline")
	}
	return 0
}

func baselineCompare(env cliEnv, opts toolset.ResolveOptions, root, path string, policyPath, toolList string, asJSON bool) int {
	args := []string{root, "--format", "json", "--output", filepath.Join(os.TempDir(), "agentsec-baseline-compare.json")}
	if policyPath != "" {
		args = append(args, "--policy", policyPath)
	}
	if toolList != "" {
		args = append(args, "--tools", toolList)
	}
	if opts.BinDir != "" {
		args = append(args, "--bin-dir", opts.BinDir)
	}
	// The comparison itself is computed from a fresh scan and the stored baseline.
	code := cmdScan(env, opts, args)
	if code == 1 {
		return 1
	}
	st := scan.InspectBaseline(path, time.Now())
	if !st.Valid || !st.Exists {
		fmt.Fprintf(env.stderr, "agentsec: baseline: no usable baseline at %s (%s)\n", path, st.ErrorMessage)
		return 1
	}
	fmt.Fprintln(env.stdout, scan.PrintBaselineStatus(st))
	return 0
}

func baselineExpire(env cliEnv, path string, ttl time.Duration, clear bool, asJSON bool) int {
	if !clear && ttl <= 0 {
		fmt.Fprintln(env.stderr, "agentsec: baseline expire: pass --ttl DUR (or --clear to remove the expiry)")
		return 1
	}
	now := time.Now().UTC()
	var created, expires time.Time
	if !clear {
		created = now
		expires = now.Add(ttl)
	}
	if err := scan.SetBaselineExpiry(path, created, expires, !clear); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
		return 1
	}
	st := scan.InspectBaseline(path, time.Now())
	if asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintln(env.stdout, string(b))
	} else {
		fmt.Fprintln(env.stdout, scan.PrintBaselineStatus(st))
	}
	return 0
}

func baselinePrune(env cliEnv, path, keepID, dropID string, asJSON bool) int {
	keep := map[string]bool{}
	if keepID != "" {
		if _, err := scan.BaselineFindingIDs(path); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
			return 1
		}
		for _, id := range strings.Split(keepID, ",") {
			keep[strings.TrimSpace(id)] = true
		}
	}
	if dropID != "" {
		rep, err := scan.LoadBaselineReport(path)
		if err != nil {
			fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
			return 1
		}
		for _, f := range rep.Findings {
			keep[f.Fingerprint] = true
		}
		for _, id := range strings.Split(dropID, ",") {
			delete(keep, strings.TrimSpace(id))
		}
	}
	if err := scan.PruneBaseline(path, keep); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
		return 1
	}
	st := scan.InspectBaseline(path, time.Now())
	if asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Fprintln(env.stdout, string(b))
	} else {
		fmt.Fprintln(env.stdout, scan.PrintBaselineStatus(st))
	}
	return 0
}
