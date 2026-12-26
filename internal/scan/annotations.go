package scan

import (
	"fmt"
	"strings"
)

// Annotations renders GitHub Actions workflow commands for a report:
// `::error` for findings that make the scan fail and `::warning` for other
// non-suppressed findings of medium severity or higher. Allowed (suppressed)
// findings are omitted. Messages are escaped per the workflow-command rules so
// untrusted finding text cannot inject extra commands.
func Annotations(r Report) string {
	var b strings.Builder
	for _, f := range r.Findings {
		if f.Policy != nil && f.Policy.Action == "allow" {
			continue
		}
		level := "warning"
		if f.Fails {
			level = "error"
		} else if Rank(f.Severity) < Rank("medium") {
			continue
		}
		var props []string
		if f.File != "" {
			props = append(props, "file="+escapeAnnotationProp(f.File))
			if f.Line > 0 {
				props = append(props, fmt.Sprintf("line=%d", f.Line))
			}
		}
		props = append(props, "title="+escapeAnnotationProp(f.Tool+" "+f.RuleID))
		msg := firstNonEmpty(f.Message, f.Title, f.RuleID)
		if f.Suggestion != "" {
			msg += " (fix: " + f.Suggestion + ")"
		}
		if f.Policy != nil && f.Policy.Action == "override" && f.Policy.OriginalSeverity != "" {
			msg += fmt.Sprintf(" [policy %s: severity %s -> %s]", f.Policy.RuleID, f.Policy.OriginalSeverity, f.Severity)
		}
		fmt.Fprintf(&b, "::%s %s::%s\n", level, strings.Join(props, ","), escapeAnnotationData(msg))
	}
	return b.String()
}

func escapeAnnotationData(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

func escapeAnnotationProp(s string) string {
	s = escapeAnnotationData(s)
	s = strings.ReplaceAll(s, ":", "%3A")
	s = strings.ReplaceAll(s, ",", "%2C")
	return s
}
