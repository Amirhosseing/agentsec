package scan

import (
	"fmt"
	"strings"
)

// Text renders the report as a human-readable summary with per-tool lines and
// normalised findings.
func Text(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "AgentSec scan %s — %s\n", r.Version, r.Root)
	fmt.Fprintf(&b, "fail-on: %s\n\n", r.FailOn)
	b.WriteString("tools:\n")
	for _, tr := range r.Tools {
		label := tr.Status
		if tr.Status == StatusRan {
			word := "findings"
			if tr.Findings == 1 {
				word = "finding"
			}
			label = fmt.Sprintf("ran  %d %s", tr.Findings, word)
			if tr.Targets > 0 {
				label += fmt.Sprintf("  (%d target(s))", tr.Targets)
			}
		} else if tr.Status == StatusError && tr.Message != "" {
			label += ": " + tr.Message
		}
		fmt.Fprintf(&b, "  %-16s %s\n", tr.Name, label)
	}
	if r.ChangedOnly != nil {
		fmt.Fprintf(&b, "\nchanged-only since %s: %d changed file(s), %d finding(s) outside changed files dropped\n",
			r.ChangedOnly.Since, len(r.ChangedOnly.Files), r.ChangedOnly.DroppedFindings)
	}
	if r.Baseline != nil {
		bd := r.Baseline
		fmt.Fprintf(&b, "\nbaseline: %d baseline finding(s) · new %d (critical %d, high %d, medium %d, low %d, info %d; max %s) · existing %d · fixed %d\n",
			bd.BaselineFindings, bd.New, bd.NewCritical, bd.NewHigh, bd.NewMedium, bd.NewLow, bd.NewInfo, bd.NewMaxSeverity, bd.Existing, bd.Fixed)
	}
	if len(r.Findings) > 0 {
		fmt.Fprintf(&b, "\nfindings (%d):\n", len(r.Findings))
		for _, f := range r.Findings {
			loc := ""
			if f.File != "" {
				loc = "  " + f.File
				if f.Line > 0 {
					loc += fmt.Sprintf(":%d", f.Line)
				}
			}
			statusTag := ""
			switch f.Status {
			case "new":
				statusTag = " [new]"
			case "existing":
				statusTag = " [existing]"
			}
			fmt.Fprintf(&b, "  [%s]%s %s %s  %s\n", f.Severity, statusTag, f.Tool, f.RuleID, f.Title)
			if f.Message != "" {
				fmt.Fprintf(&b, "      %s\n", oneLine(f.Message, 300))
			}
			if loc != "" {
				fmt.Fprintf(&b, "     %s\n", loc)
			}
			if f.Suggestion != "" {
				fmt.Fprintf(&b, "      fix: %s\n", oneLine(f.Suggestion, 300))
			}
		}
	}
	s := r.Summary
	fmt.Fprintf(&b, "\nsummary: %d findings (critical %d, high %d, medium %d, low %d, info %d)  max severity: %s\n",
		s.Findings, s.Critical, s.High, s.Medium, s.Low, s.Info, s.MaxSeverity)
	switch s.ExitCode {
	case 2:
		if r.Baseline != nil {
			fmt.Fprintf(&b, "exit code: 2 (new findings at or above %s)\n", r.FailOn)
		} else {
			fmt.Fprintf(&b, "exit code: 2 (findings at or above %s)\n", r.FailOn)
		}
	case 1:
		if s.ToolsError > 0 {
			fmt.Fprintln(&b, "exit code: 1 (one or more scanners failed)")
		} else {
			fmt.Fprintln(&b, "exit code: 1 (no scan tools available)")
		}
	default:
		fmt.Fprintln(&b, "exit code: 0")
	}
	return b.String()
}

// OneLine renders the one-line summary used when a report is written to a file.
func OneLine(r Report) string {
	s := r.Summary
	line := fmt.Sprintf("agentsec scan: %d findings (critical %d, high %d, medium %d, low %d, info %d), max severity %s, exit %d",
		s.Findings, s.Critical, s.High, s.Medium, s.Low, s.Info, s.MaxSeverity, s.ExitCode)
	if r.Baseline != nil {
		line += fmt.Sprintf("; baseline: %d new, %d existing, %d fixed", r.Baseline.New, r.Baseline.Existing, r.Baseline.Fixed)
	}
	if r.ChangedOnly != nil {
		line += fmt.Sprintf("; changed-only since %s (%d file(s))", r.ChangedOnly.Since, len(r.ChangedOnly.Files))
	}
	return line
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
	if max > 0 && len(s) > max {
		s = s[:max] + "…"
	}
	return s
}
