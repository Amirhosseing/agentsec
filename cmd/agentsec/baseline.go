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

Expired baselines are never silently used: scan ignores an expired baseline and
treats every finding as new; status and compare print the expiry.`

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
	cfg := scan.Options{Root: absRoot, Repo: repo, TrustgateContext: contextPath, PolicyFile: policyPath}
	if tools != "" {
		cfg.Tools = strings.Split(tools, ",")
	}
	if timeoutStr != "" {
		cfg.Timeout, err = time.ParseDuration(timeoutStr)
		if err != nil || cfg.Timeout <= 0 {
			fmt.Fprintln(env.stderr, "agentsec: baseline: invalid --timeout")
			return 1
		}
	}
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
		cfg.BaselineTTL = duration
		cfg.RequireAll = true
		return baselineCreate(env, opts, baselinePath, cfg)
	case "status":
		return baselineStatus(env, absRoot, baselinePath, asJSON)
	case "compare":
		return baselineCompare(env, opts, baselinePath, cfg, asJSON)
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

func baselineCreate(env cliEnv, opts toolset.ResolveOptions, path string, cfg scan.Options) int {
	report, err := runLocalScan(opts, cfg)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
		return 1
	}
	if report.Summary.ExitCode == 1 {
		fmt.Fprint(env.stderr, scan.Text(report))
		return 1
	}
	if err := scan.WriteJSONDocument(path+".sarif", scan.SARIF(report)); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
		return 1
	}
	if err := scan.SaveBaselineReport(path, report); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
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
	if st.Expired && !asJSON {
		fmt.Fprintln(env.stdout, "baseline is expired: recreate it with `agentsec baseline create` before using --baseline")
	}
	return 0
}

func baselineCompare(env cliEnv, opts toolset.ResolveOptions, path string, cfg scan.Options, asJSON bool) int {
	from, err := scan.LoadBaselineReport(path)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
		return 1
	}
	if expired, _, _ := scan.BaselineExpiry(from, time.Now()); expired {
		fmt.Fprintln(env.stderr, "agentsec: baseline has expired; recreate it before relying on this comparison")
	}
	to, err := runLocalScan(opts, cfg)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: baseline: %v\n", err)
		return 1
	}
	diff := scan.DiffReports(from, to)
	if asJSON {
		if err := json.NewEncoder(env.stdout).Encode(diff); err != nil {
			fmt.Fprintln(env.stderr, err)
			return 1
		}
	} else {
		s := diff.Summary
		fmt.Fprintf(env.stdout, "baseline: %d new, %d fixed, %d unverified, %d changed, %d unchanged\n", s.New, s.Fixed, s.Unverified, s.Changed, s.Unchanged)
	}
	if to.Summary.ExitCode == 1 || to.Summary.ToolsMissing > 0 {
		fmt.Fprintf(env.stderr, "agentsec: baseline: incomplete scan (%d missing, %d failed)\n", to.Summary.ToolsMissing, to.Summary.ToolsError)
		return 1
	}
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
