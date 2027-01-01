// Package scan implements `agentsec scan`: one offline, read-only pass over a
// workspace that runs every applicable Agent Security Stack scanner
// (agent-preflight, preflight, trustgate, preflight-detect and aig analyze),
// normalises their findings into an agentsec.report/v1 report and renders it
// as text, JSON or SARIF 2.1.0.
//
// The engine takes resolver/executor callbacks so the CLI, the MCP server and
// the web GUI share identical behaviour, workspace confinement and progress
// streaming.
package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/policy"
	"github.com/Amirhosseing/agentsec/internal/toolset"
	"github.com/Amirhosseing/agentsec/internal/version"
)

// Schema is the report schema identifier emitted by Run.
const Schema = "agentsec.report/v1"

// DefaultFailOn is the default severity threshold that makes scan exit 2.
const DefaultFailOn = "high"

// DefaultTools lists the scanners `agentsec scan` runs, in report order.
var DefaultTools = []string{"agent-preflight", "preflight", "trustgate", "preflight-detect", "aig"}

// Tool statuses recorded in ToolResult.Status.
const (
	StatusRan       = "ran"
	StatusNoTargets = "no_targets"
	StatusMissing   = "missing"
	StatusError     = "error"
)

// Options configures one scan run.
type Options struct {
	// Root is the directory to scan (absolute, or relative to the process cwd).
	Root string
	// FailOn is the minimum severity (critical, high, medium, low, info, none)
	// that makes the scan exit code 2. When empty, the policy's fail_on is used
	// if set, otherwise DefaultFailOn. An explicit value (including "none")
	// overrides all policy thresholds.
	FailOn string
	// Tools optionally restricts which scanners run. Nil means DefaultTools.
	Tools []string
	// Repo optionally supplies OWNER/REPO to trustgate. When empty, Run tries
	// to derive it from the root's .git/config origin URL.
	Repo string
	// TrustgateContext optionally supplies a trustgate context JSON file.
	TrustgateContext string
	// Now returns the report timestamp. Default time.Now (UTC).
	Now func() time.Time
	// Version is recorded in the report. Default version.Version.
	Version string
	// Resolve and Exec are required: they resolve a managed tool name and run it
	// with explicit argument arrays (never a shell).
	Resolve func(name string) (toolset.Resolved, bool)
	Exec    func(ctx context.Context, res toolset.Resolved, args []string, dir string) (stdout, stderr string, exit int)
	// Progress, when set, receives short human-readable progress lines.
	Progress func(line string)
	// Timeout bounds each individual tool invocation. Default 2 minutes.
	Timeout time.Duration
	// DataDir locates bundled share data for a resolved tool (used for the
	// preflight-detect rules directory). Nil means toolset.DataDir.
	DataDir func(res toolset.Resolved) string
	// MaxSnapshots caps how many AIG snapshots are analysed. Default 64.
	MaxSnapshots int
	// BaselineFile optionally points at a previous agentsec.report/v1 JSON
	// report. Findings present in it are marked "existing" and only new
	// findings can make the scan exit 2. An expired baseline is ignored.
	BaselineFile string
	// BaselineTTL optionally expires the baseline report at generation time
	// (Go duration such as 168h). Empty means no expiry.
	BaselineTTL time.Duration
	// RequireAll makes any selected missing scanner a setup error. It is the
	// safe default for CI, where silently reduced coverage must not pass.
	RequireAll bool
	// ChangedOnly restricts findings to files changed since Since (plus
	// untracked files) when the scan root is inside a git repository. Findings
	// without a file path are always kept.
	ChangedOnly bool
	// Since is the git commit/ref for ChangedOnly (default "HEAD").
	Since string
	// ChangedFilesFn overrides git-based change detection (used by tests).
	ChangedFilesFn func(root, since string) ([]string, error)
	// PolicyFile optionally points at an agentsec.policy/v1 YAML/JSON policy
	// file: per-path thresholds, allowlisted findings (owner + expiry) and
	// severity overrides.
	PolicyFile string
}

// FindingPolicy records the policy rule that matched a finding.
type FindingPolicy struct {
	RuleID           string `json:"rule_id"`
	Action           string `json:"action"` // allow | override
	Owner            string `json:"owner"`
	Reason           string `json:"reason,omitempty"`
	Expires          string `json:"expires"`
	OriginalSeverity string `json:"original_severity,omitempty"`
}

// PolicyInfo summarises how the scan policy affected a report.
type PolicyInfo struct {
	File       string   `json:"file"`
	Version    string   `json:"version"`
	Rules      int      `json:"rules"`
	PathRules  int      `json:"path_rules"`
	Suppressed int      `json:"suppressed"`
	Overridden int      `json:"overridden"`
	Expired    []string `json:"expired"`
	Warnings   []string `json:"warnings,omitempty"`
}

// Finding is one normalised security finding from any scanner.
type Finding struct {
	Tool        string         `json:"tool"`
	RuleID      string         `json:"rule_id"`
	Title       string         `json:"title,omitempty"`
	Severity    string         `json:"severity"` // critical, high, medium, low, info
	Message     string         `json:"message,omitempty"`
	File        string         `json:"file,omitempty"` // workspace-relative, forward slashes
	Line        int            `json:"line,omitempty"`
	Suggestion  string         `json:"suggestion,omitempty"`
	Fingerprint string         `json:"fingerprint"`
	Status      string         `json:"status,omitempty"` // new | existing (only with a baseline)
	Policy      *FindingPolicy `json:"policy,omitempty"`
	Fails       bool           `json:"fails,omitempty"` // true when this finding makes the scan exit 2
}

// ToolResult reports what happened for one scanner.
type ToolResult struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // ran, no_targets, missing, error
	ExitCode   int    `json:"exit_code"`
	Findings   int    `json:"findings"`
	Targets    int    `json:"targets,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Message    string `json:"message,omitempty"`
	// Incomplete is set when the scanner ran but could not cover every target.
	// Message explains what was left out. --require-all turns it into exit 1.
	Incomplete bool `json:"incomplete,omitempty"`
}

// Summary aggregates tool results and findings.
type Summary struct {
	ToolsRun       int    `json:"tools_run"`
	ToolsNoTargets int    `json:"tools_no_targets"`
	ToolsMissing   int    `json:"tools_missing"`
	ToolsError     int    `json:"tools_error"`
	Findings       int    `json:"findings"`
	Critical       int    `json:"critical"`
	High           int    `json:"high"`
	Medium         int    `json:"medium"`
	Low            int    `json:"low"`
	Info           int    `json:"info"`
	MaxSeverity    string `json:"max_severity"`
	FailOn         string `json:"fail_on"`
	Suppressed     int    `json:"suppressed"`
	Overridden     int    `json:"overridden"`
	Failing        int    `json:"failing"`
	ExitCode       int    `json:"exit_code"`
}

// Report is the agentsec.report/v1 document.
type Report struct {
	Schema       string              `json:"schema"`
	Version      string              `json:"version"`
	GeneratedAt  string              `json:"generated_at"`
	Root         string              `json:"root"`
	FailOn       string              `json:"fail_on"`
	Summary      Summary             `json:"summary"`
	Baseline     *BaselineDiff       `json:"baseline,omitempty"`
	ChangedOnly  *ChangedOnlyInfo    `json:"changed_only,omitempty"`
	Policy       *PolicyInfo         `json:"policy,omitempty"`
	BaselineMeta *BaselineReportMeta `json:"baseline_meta,omitempty"`
	// BaselineExpired is set when the supplied baseline had expired and was
	// ignored. It holds the expiry time.
	BaselineExpired string       `json:"baseline_expired,omitempty"`
	Tools           []ToolResult `json:"tools"`
	Findings        []Finding    `json:"findings"`
}

var (
	validSeverities = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
	repoPattern     = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// NormalizeSeverity maps scanner-specific severities onto the unified scale.
// agent-preflight/preflight use error/warning/note; the other scanners use
// critical/high/medium/low/info. An unknown or empty value maps to "high" so it
// can never slip under a threshold; the scan also reports it as a scanner error.
func NormalizeSeverity(s string) string {
	severity, ok := parseSeverity(s)
	if !ok {
		return "high"
	}
	return severity
}

func parseSeverity(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical", true
	case "high", "error", "err":
		return "high", true
	case "medium", "warning", "warn", "moderate":
		return "medium", true
	case "low", "note":
		return "low", true
	case "info", "informational":
		return "info", true
	default:
		return "", false
	}
}

// Rank returns the numeric order of a unified severity (info=1 ... critical=5).
func Rank(severity string) int { return validSeverities[severity] }

// ParseTools validates and normalises a tool selection list. An empty list
// returns DefaultTools.
func ParseTools(list []string) ([]string, error) {
	if len(list) == 0 {
		return append([]string(nil), DefaultTools...), nil
	}
	known := map[string]bool{}
	for _, n := range DefaultTools {
		known[n] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	var unknown []string
	for _, raw := range list {
		n := strings.ToLower(strings.TrimSpace(raw))
		if n == "" {
			continue
		}
		if !known[n] {
			unknown = append(unknown, raw)
			continue
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown scan tool(s) %s (available: %s)", strings.Join(unknown, ", "), strings.Join(DefaultTools, ", "))
	}
	if len(out) == 0 {
		return nil, errors.New("no scan tools selected")
	}
	return out, nil
}

// ValidateFailOn normalises a fail_on value (empty means DefaultFailOn).
func ValidateFailOn(value string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		v = DefaultFailOn
	}
	if v == "none" || validSeverities[v] > 0 {
		return v, nil
	}
	return "", fmt.Errorf("invalid fail_on %q (use critical, high, medium, low, info or none)", value)
}

// Run executes the configured scanners and returns the aggregated report.
// Errors are returned only for setup problems (bad options, missing root,
// unreadable tool data); scanner failures are recorded per tool in the report.
func Run(ctx context.Context, opts Options) (Report, error) {
	if opts.Resolve == nil || opts.Exec == nil {
		return Report{}, errors.New("scan: Resolve and Exec are required")
	}
	if strings.TrimSpace(opts.Root) == "" {
		opts.Root = "."
	}
	absRoot, err := filepath.Abs(opts.Root)
	if err != nil {
		return Report{}, fmt.Errorf("scan root %q: %w", opts.Root, err)
	}
	if real, rerr := filepath.EvalSymlinks(absRoot); rerr == nil {
		absRoot = real
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return Report{}, fmt.Errorf("scan root %q is not a directory", opts.Root)
	}
	var pol *policy.Policy
	policyDisplay := ""
	if strings.TrimSpace(opts.PolicyFile) != "" {
		loaded, perr := policy.Load(opts.PolicyFile)
		if perr != nil {
			return Report{}, perr
		}
		pol = &loaded
		policyDisplay = displayPolicyPath(absRoot, opts.PolicyFile)
	}
	explicitFailOn := strings.TrimSpace(opts.FailOn) != ""
	var failOn string
	switch {
	case explicitFailOn:
		failOn, err = ValidateFailOn(opts.FailOn)
		if err != nil {
			return Report{}, err
		}
	case pol != nil && pol.FailOn != "":
		failOn = pol.FailOn
	default:
		failOn = DefaultFailOn
	}
	tools, err := ParseTools(opts.Tools)
	if err != nil {
		return Report{}, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Minute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Version == "" {
		opts.Version = version.Version
	}
	if opts.DataDir == nil {
		opts.DataDir = toolset.DataDir
	}
	if opts.MaxSnapshots <= 0 {
		opts.MaxSnapshots = 64
	}
	repo := strings.TrimSpace(opts.Repo)
	if repo != "" && !repoPattern.MatchString(repo) {
		return Report{}, fmt.Errorf("repo must look like OWNER/REPO")
	}
	if repo == "" {
		repo = DetectRepo(absRoot)
	}
	contextAbs := ""
	if strings.TrimSpace(opts.TrustgateContext) != "" {
		c, err := filepath.Abs(opts.TrustgateContext)
		if err != nil {
			return Report{}, fmt.Errorf("trustgate context: %w", err)
		}
		if st, serr := os.Stat(c); serr != nil || st.IsDir() {
			return Report{}, fmt.Errorf("trustgate context %q is not a readable file", opts.TrustgateContext)
		}
		contextAbs = c
	}

	var baselineSnapshot *BaselineSnapshot
	baselineExpired := ""
	if strings.TrimSpace(opts.BaselineFile) != "" {
		snapshot, err := LoadBaselineSnapshot(opts.BaselineFile)
		if err != nil {
			return Report{}, err
		}
		expired, expiresAt, _ := BaselineExpiry(Report{BaselineMeta: snapshot.Meta}, opts.Now())
		if expired {
			baselineExpired = "invalid expiry date"
			if !expiresAt.IsZero() {
				baselineExpired = expiresAt.UTC().Format(time.RFC3339)
			}
		} else {
			baselineSnapshot = &snapshot
		}
	}
	var (
		changedSet map[string]bool
		changed    []string
		sinceUsed  string
	)
	if opts.ChangedOnly {
		sinceUsed = strings.TrimSpace(opts.Since)
		if sinceUsed == "" {
			sinceUsed = "HEAD"
		}
		fn := opts.ChangedFilesFn
		if fn == nil {
			fn = GitChangedFiles
		}
		files, err := fn(absRoot, sinceUsed)
		if err != nil {
			return Report{}, err
		}
		changed = append([]string(nil), files...)
		changedSet = make(map[string]bool, len(files))
		for _, f := range files {
			changedSet[normalizeRelPath(f)] = true
		}
	}

	progress := func(format string, args ...any) {
		if opts.Progress != nil {
			opts.Progress(fmt.Sprintf(format, args...))
		}
	}

	report := Report{
		Schema:      Schema,
		Version:     opts.Version,
		GeneratedAt: opts.Now().UTC().Format(time.RFC3339),
		Root:        absRoot,
		FailOn:      failOn,
		Tools:       make([]ToolResult, 0, len(tools)),
		Findings:    make([]Finding, 0),

		BaselineExpired: baselineExpired,
	}
	if baselineExpired != "" {
		progress("[scan] baseline expired (%s) and was ignored: every finding is treated as new", baselineExpired)
	}
	if opts.BaselineTTL > 0 {
		report.BaselineMeta = &BaselineReportMeta{
			CreatedAt: opts.Now().UTC().Format(time.RFC3339),
			ExpiresAt: opts.Now().UTC().Add(opts.BaselineTTL).Format(time.RFC3339),
		}
	}

	for _, toolName := range tools {
		res, ok := opts.Resolve(toolName)
		if !ok || !res.Found {
			report.Tools = append(report.Tools, ToolResult{Name: toolName, Status: StatusMissing, ExitCode: 0,
				Message: "tool not installed"})
			progress("[scan] %s: not installed (skipped)", toolName)
			continue
		}
		progress("[scan] %s: scanning %s", toolName, absRoot)
		started := time.Now()
		callCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		tr, findings := runOne(callCtx, &opts, absRoot, toolName, res, repo, contextAbs)
		cancel()
		tr.DurationMS = time.Since(started).Milliseconds()
		tr.Findings = len(findings)
		report.Tools = append(report.Tools, tr)
		report.Findings = append(report.Findings, findings...)
		switch tr.Status {
		case StatusRan:
			progress("[scan] %s: %d finding(s)", toolName, len(findings))
			if tr.Incomplete {
				progress("[scan] %s: incomplete: %s", toolName, tr.Message)
			}
		case StatusNoTargets:
			progress("[scan] %s: no matching targets", toolName)
		case StatusError:
			progress("[scan] %s: error: %s", toolName, tr.Message)
		}
	}

	// Fingerprints are computed on the full result before any filtering so
	// baseline "fixed" counts compare against everything that was scanned.
	ensureFingerprints(report.Findings)
	fullFindings := append([]Finding(nil), report.Findings...)
	if baselineSnapshot != nil {
		// Mark statuses on the full result before filtering or policy overrides;
		// statistics are computed on the displayed findings below.
		classifyBaseline(report.Findings, *baselineSnapshot)
	}
	if changedSet != nil {
		filtered, dropped := filterChanged(report.Findings, changedSet, trustInputsChanged(absRoot, changed))
		report.Findings = filtered
		info := &ChangedOnlyInfo{Since: sinceUsed, Files: changed, DroppedFindings: dropped}
		if len(info.Files) > maxChangedFilesListed {
			info.Files = info.Files[:maxChangedFilesListed]
			info.Truncated = true
		}
		if info.Files == nil {
			info.Files = []string{}
		}
		report.ChangedOnly = info
		progress("[scan] changed-only since %s: %d file(s), %d finding(s) outside changed files dropped", sinceUsed, len(changed), dropped)
	}
	scanNow := opts.Now()
	if pol != nil {
		pi := applyPolicy(report.Findings, *pol, scanNow)
		pi.File = policyDisplay
		pi.Version = pol.Version
		pi.Rules = len(pol.Rules)
		pi.PathRules = len(pol.Paths)
		report.Policy = pi
		progress("[scan] policy %s: %d suppressed, %d overridden, %d expired rule(s)", policyDisplay, pi.Suppressed, pi.Overridden, len(pi.Expired))
		for _, warning := range pi.Warnings {
			progress("[scan] policy warning: %s", warning)
		}
	}
	if baselineSnapshot != nil {
		report.Baseline = applyBaseline(report.Findings, *baselineSnapshot, fullFindings, report.Tools)
		progress("[scan] baseline: %d new, %d existing, %d fixed, %d unverified", report.Baseline.New, report.Baseline.Existing, report.Baseline.Fixed, report.Baseline.Unverified)
	}
	// Tool finding counts reflect the displayed findings.
	perTool := map[string]int{}
	for _, f := range report.Findings {
		perTool[f.Tool]++
	}
	for i := range report.Tools {
		report.Tools[i].Findings = perTool[report.Tools[i].Name]
	}

	summarize(&report, pol, explicitFailOn, opts.RequireAll)
	return report, nil
}

// displayPolicyPath returns the policy path as shown in reports: relative to
// the scan root with forward slashes when it lives inside the root, otherwise
// the absolute path.
func displayPolicyPath(root, given string) string {
	abs, err := filepath.Abs(given)
	if err != nil {
		return filepath.ToSlash(given)
	}
	if real, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		abs = real
	}
	if rel, rerr := filepath.Rel(root, abs); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(abs)
}

// applyPolicy matches each displayed finding against the policy rules. Allowed
// findings keep their severity and get Policy.Action "allow"; overridden
// findings take the rule's severity and record the original one.
func applyPolicy(findings []Finding, pol policy.Policy, now time.Time) *PolicyInfo {
	info := &PolicyInfo{Expired: pol.ExpiredRuleIDs(now)}
	if info.Expired == nil {
		info.Expired = []string{}
	}
	for _, id := range info.Expired {
		if r, ok := pol.FindRule(id); ok {
			info.Warnings = append(info.Warnings, fmt.Sprintf("rule %q expired on %s and was ignored", id, r.Expires))
		}
	}
	for i := range findings {
		f := &findings[i]
		d := pol.Decide(f.Tool, f.RuleID, f.File, f.Severity, now)
		if !d.Matched {
			continue
		}
		fp := &FindingPolicy{
			RuleID:  d.RuleID,
			Action:  d.Action,
			Owner:   d.Owner,
			Reason:  d.Reason,
			Expires: d.Expires,
		}
		if d.Action == "override" {
			fp.OriginalSeverity = d.OriginalSeverity
			f.Severity = d.Severity
			info.Overridden++
		} else {
			info.Suppressed++
		}
		f.Policy = fp
	}
	return info
}

func summarize(report *Report, pol *policy.Policy, explicitFailOn bool, requireAll bool) {
	s := Summary{FailOn: report.FailOn, MaxSeverity: "none"}
	incomplete := false
	for _, tr := range report.Tools {
		switch tr.Status {
		case StatusRan:
			s.ToolsRun++
			incomplete = incomplete || tr.Incomplete
		case StatusNoTargets:
			s.ToolsNoTargets++
		case StatusMissing:
			s.ToolsMissing++
		case StatusError:
			s.ToolsError++
		}
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		s.Findings++
		switch f.Severity {
		case "critical":
			s.Critical++
		case "high":
			s.High++
		case "medium":
			s.Medium++
		case "low":
			s.Low++
		default:
			s.Info++
		}
		allowed := f.Policy != nil && f.Policy.Action == "allow"
		if allowed {
			s.Suppressed++
		} else {
			if f.Policy != nil && f.Policy.Action == "override" {
				s.Overridden++
			}
			if Rank(f.Severity) > Rank(s.MaxSeverity) {
				s.MaxSeverity = f.Severity
			}
		}
		threshold := report.FailOn
		if !explicitFailOn && pol != nil {
			threshold = pol.Threshold(f.Tool, f.File, report.FailOn)
		}
		eligible := !allowed && (report.Baseline == nil || f.Status == "new")
		f.Fails = eligible && threshold != "none" && Rank(f.Severity) >= Rank(threshold)
		if f.Fails {
			s.Failing++
		}
	}
	switch {
	case s.ToolsError > 0:
		s.ExitCode = 1
	case requireAll && (s.ToolsMissing > 0 || incomplete):
		s.ExitCode = 1
	case s.ToolsRun == 0 && s.ToolsNoTargets == 0:
		// Every selected scanner was missing: setup failure rather than clean.
		s.ExitCode = 1
	case s.Failing > 0:
		s.ExitCode = 2
	default:
		s.ExitCode = 0
	}
	report.Summary = s
}

// ---------------------------------------------------------------------------
// Per-tool runners
// ---------------------------------------------------------------------------

type jsonFinding struct {
	RuleID         string           `json:"rule_id"`
	ID             string           `json:"id"`
	Title          string           `json:"title"`
	Severity       string           `json:"severity"`
	Message        string           `json:"message"`
	Description    string           `json:"description"`
	Evidence       json.RawMessage  `json:"evidence"`
	Suggestion     string           `json:"suggestion"`
	Recommendation string           `json:"recommendation"`
	Remediation    string           `json:"remediation"`
	Explanation    string           `json:"explanation"`
	Summary        string           `json:"summary"`
	File           string           `json:"file"`
	Line           int              `json:"line"`
	Workflow       string           `json:"workflow"`
	Path           []string         `json:"path"`
	Events         []map[string]any `json:"events"`
}

type jsonDoc struct {
	Schema       string          `json:"schema"`
	Status       string          `json:"status"`
	Findings     *[]jsonFinding  `json:"findings"`
	Files        json.RawMessage `json:"files"`
	FilesScanned int             `json:"files_scanned"`
	Summary      json.RawMessage `json:"summary"`
}

func parseJSONDoc(stdout string) (jsonDoc, []jsonFinding, bool) {
	var doc jsonDoc
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &doc); err != nil {
		return doc, nil, false
	}
	if doc.Findings == nil {
		return doc, nil, false
	}
	return doc, *doc.Findings, true
}

// noTargets reports whether a scanner said it found nothing to scan. Scanners
// may print {"status":"no_targets"}; current releases print one sentence. The
// sentence counts only when it is the whole output, so the same words inside a
// longer error are still reported as an error.
func noTargets(doc jsonDoc, out, errOut, sentence string) bool {
	if doc.Status == StatusNoTargets {
		return true
	}
	text := strings.TrimSpace(out + "\n" + errOut)
	return !strings.ContainsAny(text, "\r\n") && strings.Contains(strings.ToLower(text), sentence)
}

// checkSeverities turns unknown severities into a scanner error. The findings
// are still reported, as high.
func checkSeverities(tr ToolResult, raw []jsonFinding) ToolResult {
	for _, jf := range raw {
		if _, ok := parseSeverity(jf.Severity); !ok {
			tr.Status = StatusError
			tr.Message = fmt.Sprintf("unknown severity %q for rule %s; reported as high", jf.Severity, firstNonEmpty(jf.RuleID, jf.ID, "(none)"))
			return tr
		}
	}
	return tr
}

func rawString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

func lastLine(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return strings.TrimSpace(s)
}

func runOne(ctx context.Context, opts *Options, absRoot, toolName string, res toolset.Resolved, repo, contextAbs string) (ToolResult, []Finding) {
	switch toolName {
	case "agent-preflight":
		return runAgentPreflight(ctx, opts, absRoot, res)
	case "preflight":
		return runPreflight(ctx, opts, absRoot, res)
	case "trustgate":
		return runTrustgate(ctx, opts, absRoot, res, repo, contextAbs)
	case "preflight-detect":
		return runPreflightDetect(ctx, opts, absRoot, res)
	case "aig":
		return runAIG(ctx, opts, absRoot, res)
	}
	return ToolResult{Name: toolName, Status: StatusError, Message: "unsupported scanner"}, nil
}

func runAgentPreflight(ctx context.Context, opts *Options, absRoot string, res toolset.Resolved) (ToolResult, []Finding) {
	tr := ToolResult{Name: "agent-preflight"}
	args := []string{"check", "-path", absRoot, "-format", "json", "-fail-on", "none", "-allow-empty"}
	out, errOut, code := opts.Exec(ctx, res, args, absRoot)
	tr.ExitCode = code
	if code == 124 {
		return toolError(tr, out+errOut, "timed out"), nil
	}
	doc, raw, ok := parseJSONDoc(out)
	if !ok {
		combined := out + "\n" + errOut
		if noTargets(doc, out, errOut, "no agent or mcp configuration found") {
			tr.Status = StatusNoTargets
			return tr, nil
		}
		return toolError(tr, combined, fmt.Sprintf("unexpected output (exit %d)", code)), nil
	}
	tr.Status = StatusRan
	tr.Targets = rawCount(doc.Files)
	findings := make([]Finding, 0, len(raw))
	for _, jf := range raw {
		findings = append(findings, Finding{
			Tool:       "agent-preflight",
			RuleID:     firstNonEmpty(jf.RuleID, jf.ID),
			Title:      jf.Title,
			Severity:   NormalizeSeverity(jf.Severity),
			Message:    firstNonEmpty(jf.Message, jf.Description),
			File:       relPath(absRoot, jf.File),
			Line:       jf.Line,
			Suggestion: jf.Suggestion,
		})
	}
	return checkSeverities(tr, raw), findings
}

func runPreflight(ctx context.Context, opts *Options, absRoot string, res toolset.Resolved) (ToolResult, []Finding) {
	tr := ToolResult{Name: "preflight"}
	args := []string{"check", "-path", absRoot, "-adapter", "auto", "-format", "json", "-fail-on", "none"}
	out, errOut, code := opts.Exec(ctx, res, args, absRoot)
	tr.ExitCode = code
	if code == 124 {
		return toolError(tr, out+errOut, "timed out"), nil
	}
	doc, raw, ok := parseJSONDoc(out)
	if !ok {
		combined := out + "\n" + errOut
		if noTargets(doc, out, errOut, "no recognized adapter config") {
			tr.Status = StatusNoTargets
			return tr, nil
		}
		return toolError(tr, combined, fmt.Sprintf("unexpected output (exit %d)", code)), nil
	}
	tr.Status = StatusRan
	findings := make([]Finding, 0, len(raw))
	for _, jf := range raw {
		findings = append(findings, Finding{
			Tool:       "preflight",
			RuleID:     firstNonEmpty(jf.RuleID, jf.ID),
			Title:      jf.Title,
			Severity:   NormalizeSeverity(jf.Severity),
			Message:    firstNonEmpty(jf.Message, jf.Description),
			File:       relPath(absRoot, jf.File),
			Line:       jf.Line,
			Suggestion: jf.Suggestion,
		})
	}
	return checkSeverities(tr, raw), findings
}

func runTrustgate(ctx context.Context, opts *Options, absRoot string, res toolset.Resolved, repo, contextAbs string) (ToolResult, []Finding) {
	tr := ToolResult{Name: "trustgate"}
	args := []string{"scan", "--out", "json", "--fail-on", "none"}
	if repo != "" {
		args = append(args, "--repo", repo)
	}
	if contextAbs != "" {
		args = append(args, "--context", contextAbs)
	}
	args = append(args, absRoot)
	out, errOut, code := opts.Exec(ctx, res, args, absRoot)
	tr.ExitCode = code
	if code == 124 {
		return toolError(tr, out+errOut, "timed out"), nil
	}
	_, raw, ok := parseJSONDoc(out)
	if !ok {
		return toolError(tr, out+"\n"+errOut, fmt.Sprintf("unexpected output (exit %d)", code)), nil
	}
	tr.Status = StatusRan
	findings := make([]Finding, 0, len(raw))
	for _, jf := range raw {
		file := jf.Workflow
		if file == "" {
			for _, seg := range jf.Path {
				if strings.HasPrefix(seg, "workflow:") {
					file = strings.TrimPrefix(seg, "workflow:")
					break
				}
			}
		}
		findings = append(findings, Finding{
			Tool:       "trustgate",
			RuleID:     firstNonEmpty(jf.RuleID, jf.ID),
			Title:      jf.Title,
			Severity:   NormalizeSeverity(jf.Severity),
			Message:    jf.Message,
			File:       relPath(absRoot, file),
			Suggestion: jf.Recommendation,
		})
	}
	return checkSeverities(tr, raw), findings
}

func runPreflightDetect(ctx context.Context, opts *Options, absRoot string, res toolset.Resolved) (ToolResult, []Finding) {
	tr := ToolResult{Name: "preflight-detect"}
	args := []string{"scan", "--out", "json", "--fail-on", "none"}
	if dataDir := opts.DataDir(res); dataDir != "" {
		rules := filepath.Join(dataDir, "rules")
		if info, err := os.Stat(rules); err == nil && info.IsDir() {
			args = append(args, "--rules", rules)
		}
	}
	args = append(args, absRoot)
	out, errOut, code := opts.Exec(ctx, res, args, absRoot)
	tr.ExitCode = code
	if code == 124 {
		return toolError(tr, out+errOut, "timed out"), nil
	}
	doc, raw, ok := parseJSONDoc(out)
	if !ok {
		combined := out + "\n" + errOut
		if noTargets(doc, out, errOut, "no supported telemetry files found") {
			tr.Status = StatusNoTargets
			return tr, nil
		}
		return toolError(tr, combined, fmt.Sprintf("unexpected output (exit %d)", code)), nil
	}
	tr.Status = StatusRan
	tr.Targets = doc.FilesScanned
	findings := make([]Finding, 0, len(raw))
	for _, jf := range raw {
		file := jf.File
		line := jf.Line
		if file == "" {
			for _, ev := range jf.Events {
				if sf, ok := ev["source.file"].(string); ok && sf != "" {
					file = sf
				}
				if sl, ok := ev["source.line"].(float64); ok && sl > 0 {
					line = int(sl)
				}
				if file != "" {
					break
				}
			}
		}
		findings = append(findings, Finding{
			Tool:       "preflight-detect",
			RuleID:     firstNonEmpty(jf.RuleID, jf.ID),
			Title:      jf.Title,
			Severity:   NormalizeSeverity(jf.Severity),
			Message:    firstNonEmpty(jf.Description, jf.Message, rawString(jf.Evidence)),
			File:       relPath(absRoot, file),
			Line:       line,
			Suggestion: firstNonEmpty(jf.Suggestion, jf.Recommendation),
		})
	}
	return checkSeverities(tr, raw), findings
}

// maxSnapshotBytes caps one AIG snapshot passed to the analyzer.
const maxSnapshotBytes = 16 << 20

var aigSchemaMarker = []byte("agent-identity-graph/v1")

// FindAIGSnapshots returns JSON files under root that declare the AIG snapshot
// schema (agent-identity-graph/v1), sorted by path and capped at max. skipped
// counts snapshots that exist but were left out because of the cap or size.
func FindAIGSnapshots(root string, max int) (snapshots []string, skipped int) {
	if max <= 0 {
		max = 64
	}
	skip := map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "dist": true, "target": true}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.EqualFold(filepath.Ext(d.Name()), ".json") {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !fileContains(path, aigSchemaMarker) {
			return nil
		}
		if info.Size() > maxSnapshotBytes {
			skipped++
			return nil
		}
		snapshots = append(snapshots, path)
		return nil
	})
	sort.Strings(snapshots)
	if len(snapshots) > max {
		skipped += len(snapshots) - max
		snapshots = snapshots[:max]
	}
	return snapshots, skipped
}

// fileContains streams a file looking for marker, so the whole file is checked
// without loading it into memory.
func fileContains(path string, marker []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 64*1024)
	kept := 0
	for {
		n, err := f.Read(buf[kept:])
		if bytes.Contains(buf[:kept+n], marker) {
			return true
		}
		if err != nil {
			return false
		}
		// Keep a tail so a marker split across two reads is still found.
		total := kept + n
		kept = min(total, len(marker)-1)
		copy(buf, buf[total-kept:total])
	}
}

func runAIG(ctx context.Context, opts *Options, absRoot string, res toolset.Resolved) (ToolResult, []Finding) {
	tr := ToolResult{Name: "aig"}
	snapshots, skipped := FindAIGSnapshots(absRoot, opts.MaxSnapshots)
	if len(snapshots) == 0 && skipped == 0 {
		tr.Status = StatusNoTargets
		return tr, nil
	}
	tr.Status = StatusRan
	tr.Targets = len(snapshots)
	if skipped > 0 {
		tr.Incomplete = true
		tr.Message = fmt.Sprintf("analyzed %d of %d snapshots; %d skipped (limits: %d files, %d MiB each)",
			len(snapshots), len(snapshots)+skipped, skipped, opts.MaxSnapshots, maxSnapshotBytes>>20)
	}
	var findings []Finding
	var allRaw []jsonFinding
	for _, snap := range snapshots {
		args := []string{"analyze", snap, "--out", "json", "--fail-on", "none"}
		out, errOut, code := opts.Exec(ctx, res, args, absRoot)
		if code == 124 {
			return toolError(tr, out+errOut, "timed out"), nil
		}
		_, raw, ok := parseJSONDoc(out)
		if !ok {
			return toolError(tr, out+"\n"+errOut, fmt.Sprintf("unexpected output for %s (exit %d)", relPath(absRoot, snap), code)), nil
		}
		allRaw = append(allRaw, raw...)
		relSnap := relPath(absRoot, snap)
		for _, jf := range raw {
			msg := firstNonEmpty(jf.Message, jf.Summary, jf.Description)
			if jf.Explanation != "" {
				if msg != "" {
					msg += " — "
				}
				msg += jf.Explanation
			}
			findings = append(findings, Finding{
				Tool:       "aig",
				RuleID:     firstNonEmpty(jf.RuleID, jf.ID),
				Title:      jf.Title,
				Severity:   NormalizeSeverity(jf.Severity),
				Message:    msg,
				File:       relSnap,
				Suggestion: firstNonEmpty(jf.Remediation, jf.Suggestion),
			})
		}
	}
	return checkSeverities(tr, allRaw), findings
}

func toolError(tr ToolResult, output, fallback string) ToolResult {
	tr.Status = StatusError
	if msg := lastLine(output); msg != "" {
		tr.Message = msg
	} else {
		tr.Message = fallback
	}
	return tr
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func rawCount(raw json.RawMessage) int {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var arr []any
	if json.Unmarshal(raw, &arr) == nil {
		return len(arr)
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		return len(obj)
	}
	return 0
}

// relPath normalises a scanner-reported path to a root-relative POSIX path.
// Paths outside root keep their slash-normalised form rather than leaking
// host-specific separators.
func relPath(root, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if filepath.IsAbs(p) || (len(p) > 1 && p[1] == ':') {
		if rel, err := filepath.Rel(root, filepath.FromSlash(p)); err == nil {
			rel = filepath.ToSlash(rel)
			if rel != ".." && !strings.HasPrefix(rel, "../") && !strings.HasPrefix(rel, "/") {
				return rel
			}
		}
		return p
	}
	p = strings.TrimPrefix(p, "./")
	return p
}

// DetectRepo derives OWNER/REPO from the root's .git/config origin remote URL
// when it points at GitHub. It returns "" when nothing usable is found.
func DetectRepo(root string) string {
	data, err := os.ReadFile(filepath.Join(root, ".git", "config"))
	if err != nil {
		return ""
	}
	inOrigin := false
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inOrigin = strings.Contains(strings.ToLower(trimmed), `[remote "origin"]`)
			continue
		}
		if !inOrigin || !strings.HasPrefix(strings.ToLower(trimmed), "url") {
			continue
		}
		idx := strings.IndexByte(trimmed, '=')
		if idx < 0 {
			continue
		}
		url := strings.TrimSpace(trimmed[idx+1:])
		url = strings.TrimSuffix(url, ".git")
		var path string
		switch {
		case strings.HasPrefix(url, "https://github.com/"):
			path = strings.TrimPrefix(url, "https://github.com/")
		case strings.HasPrefix(url, "http://github.com/"):
			path = strings.TrimPrefix(url, "http://github.com/")
		case strings.HasPrefix(url, "git@github.com:"):
			path = strings.TrimPrefix(url, "git@github.com:")
		case strings.HasPrefix(url, "ssh://git@github.com/"):
			path = strings.TrimPrefix(url, "ssh://git@github.com/")
		default:
			continue
		}
		path = strings.Trim(path, "/")
		if repoPattern.MatchString(path) {
			return path
		}
	}
	return ""
}
