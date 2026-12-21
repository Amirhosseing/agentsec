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
			fmt.Fprintf(&b, "  [%s] %s %s  %s\n", f.Severity, f.Tool, f.RuleID, f.Title)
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
		fmt.Fprintf(&b, "exit code: 2 (findings at or above %s)\n", r.FailOn)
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
	return fmt.Sprintf("agentsec scan: %d findings (critical %d, high %d, medium %d, low %d, info %d), max severity %s, exit %d",
		s.Findings, s.Critical, s.High, s.Medium, s.Low, s.Info, s.MaxSeverity, s.ExitCode)
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
	if max > 0 && len(s) > max {
		s = s[:max] + "…"
	}
	return s
}
