package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// FingerprintOf returns a stable 32-hex-character fingerprint for a finding.
// It deliberately excludes line numbers (which drift as files change) and
// scanner versions, so the same finding in the same file with the same
// message keeps the same fingerprint across runs and machines.
func FingerprintOf(f Finding) string {
	h := sha256.New()
	for _, part := range []string{f.Tool, f.RuleID, f.File, oneLine(f.Message, 0), f.Title} {
		_, _ = io.WriteString(h, part)
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func ensureFingerprints(findings []Finding) {
	for i := range findings {
		if findings[i].Fingerprint == "" {
			findings[i].Fingerprint = FingerprintOf(findings[i])
		}
	}
}

// BaselineDiff summarises the comparison of the current findings against a
// previous agentsec.report/v1 baseline report.
type BaselineDiff struct {
	BaselineFindings int    `json:"baseline_findings"`
	New              int    `json:"new"`
	Existing         int    `json:"existing"`
	Fixed            int    `json:"fixed"`
	NewCritical      int    `json:"new_critical"`
	NewHigh          int    `json:"new_high"`
	NewMedium        int    `json:"new_medium"`
	NewLow           int    `json:"new_low"`
	NewInfo          int    `json:"new_info"`
	NewMaxSeverity   string `json:"new_max_severity"`
}

// ChangedOnlyInfo records the git change set used by --changed-only.
type ChangedOnlyInfo struct {
	Since           string   `json:"since"`
	Files           []string `json:"files"`
	Truncated       bool     `json:"truncated,omitempty"`
	DroppedFindings int      `json:"dropped_findings,omitempty"`
}

// BaselineReportMeta is optional provenance recorded in a baseline report.
type BaselineReportMeta struct {
	CreatedAt string `json:"created_at,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// LoadBaseline reads a previous agentsec.report/v1 JSON report and returns the
// set of finding fingerprints it contains plus its finding count. Reports
// written before fingerprints existed are supported: missing fingerprints are
// derived from the stored finding fields.
func LoadBaseline(path string) (map[string]bool, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("baseline %q: %v", path, err)
	}
	var doc struct {
		Schema   string    `json:"schema"`
		Findings []Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, 0, fmt.Errorf("baseline %q is not valid JSON: %v", path, err)
	}
	if doc.Schema != Schema {
		return nil, 0, fmt.Errorf("baseline %q has schema %q, want %q", path, doc.Schema, Schema)
	}
	ensureFingerprints(doc.Findings)
	set := make(map[string]bool, len(doc.Findings))
	for _, f := range doc.Findings {
		set[f.Fingerprint] = true
	}
	return set, len(doc.Findings), nil
}

// GitChangedFiles lists files changed since the given commit/ref (including
// committed, staged and unstaged changes) plus untracked files, relative to
// root and using forward slashes. It invokes git directly with argument
// arrays (no shell).
func GitChangedFiles(root, since string) ([]string, error) {
	since = strings.TrimSpace(since)
	if since == "" {
		since = "HEAD"
	}
	if strings.HasPrefix(since, "-") || strings.ContainsAny(since, "\x00\r\n") {
		return nil, errors.New("--since must be a git ref or commit (it must not start with '-' or contain control characters)")
	}
	run := func(args ...string) (string, string, error) {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		var out, errBuf bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			return "", "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errBuf.String()))
		}
		return out.String(), errBuf.String(), nil
	}
	if inside, _, err := run("rev-parse", "--is-inside-work-tree"); err != nil || strings.TrimSpace(inside) != "true" {
		return nil, fmt.Errorf("--changed-only requires the scan root to be inside a git repository")
	}
	// Guard against stray repositories at a filesystem root (for example a
	// global C:\.git): they are not project checkouts and diffing them is slow.
	if topOut, _, terr := run("rev-parse", "--show-toplevel"); terr != nil {
		return nil, fmt.Errorf("--changed-only requires the scan root to be inside a git repository")
	} else if top := strings.TrimSpace(strings.ReplaceAll(topOut, "\\", "/")); top != "" {
		topAbs, aerr := filepath.Abs(filepath.FromSlash(top))
		absRoot, rerr := filepath.Abs(root)
		if aerr == nil && rerr == nil && filepath.Dir(topAbs) == topAbs && filepath.Clean(absRoot) != filepath.Clean(topAbs) {
			return nil, fmt.Errorf("--changed-only requires the scan root to be inside a project git repository")
		}
	}
	if _, _, err := run("rev-parse", "--verify", "--quiet", since+"^{commit}"); err != nil {
		return nil, fmt.Errorf("--since %q is not a commit or ref in this repository", since)
	}
	diffOut, _, err := run("diff", "--name-only", "--relative", since)
	if err != nil {
		return nil, fmt.Errorf("cannot list changed files since %s: %v", since, err)
	}
	othersOut, _, err := run("ls-files", "--others", "--exclude-standard")
	if err != nil {
		return nil, fmt.Errorf("cannot list untracked files: %v", err)
	}
	seen := map[string]bool{}
	for _, blob := range []string{diffOut, othersOut} {
		for _, line := range strings.Split(strings.ReplaceAll(blob, "\r\n", "\n"), "\n") {
			p := strings.TrimSpace(filepath.ToSlash(strings.TrimPrefix(line, "./")))
			if p == "" {
				continue
			}
			seen[p] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

const maxChangedFilesListed = 500

// applyBaseline classifies findings against the baseline fingerprint set and
// returns the baseline diff statistics. Fixed counts baseline fingerprints no
// longer present in current (the full, pre-filter scan result).
func applyBaseline(findings []Finding, baseline map[string]bool, baselineCount int, currentAll []Finding) *BaselineDiff {
	present := make(map[string]bool, len(currentAll))
	for _, f := range currentAll {
		present[f.Fingerprint] = true
	}
	bd := &BaselineDiff{BaselineFindings: baselineCount, NewMaxSeverity: "none"}
	for i := range findings {
		fp := findings[i].Fingerprint
		if baseline[fp] {
			findings[i].Status = "existing"
			bd.Existing++
			continue
		}
		findings[i].Status = "new"
		bd.New++
		if findings[i].Policy != nil && findings[i].Policy.Action == "allow" {
			// Allowed (suppressed) new findings do not contribute to the new
			// risk counters or new max severity.
			continue
		}
		switch findings[i].Severity {
		case "critical":
			bd.NewCritical++
		case "high":
			bd.NewHigh++
		case "medium":
			bd.NewMedium++
		case "low":
			bd.NewLow++
		default:
			bd.NewInfo++
		}
		if Rank(findings[i].Severity) > Rank(bd.NewMaxSeverity) {
			bd.NewMaxSeverity = findings[i].Severity
		}
	}
	for fp := range baseline {
		if !present[fp] {
			bd.Fixed++
		}
	}
	return bd
}

// filterChanged keeps findings whose file is in the changed set. Findings
// without a file cannot be attributed to a path and are always kept.
func filterChanged(findings []Finding, changed map[string]bool) ([]Finding, int) {
	out := make([]Finding, 0, len(findings))
	dropped := 0
	for _, f := range findings {
		if f.File == "" {
			out = append(out, f)
			continue
		}
		if changed[normalizeRelPath(f.File)] {
			out = append(out, f)
			continue
		}
		dropped++
	}
	return out, dropped
}

func normalizeRelPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	return p
}
