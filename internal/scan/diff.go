package scan

import "sort"

// DiffSchema is the schema identifier of a report-to-report diff.
const DiffSchema = "agentsec.report.diff/v1"

// FindingChange describes a finding present in both reports whose severity or
// policy decision changed.
type FindingChange struct {
	Fingerprint  string   `json:"fingerprint"`
	Tool         string   `json:"tool"`
	RuleID       string   `json:"rule_id"`
	Title        string   `json:"title,omitempty"`
	File         string   `json:"file,omitempty"`
	Message      string   `json:"message,omitempty"`
	Changes      []string `json:"changes"`
	SeverityFrom string   `json:"severity_from,omitempty"`
	SeverityTo   string   `json:"severity_to,omitempty"`
	PolicyFrom   string   `json:"policy_from,omitempty"`
	PolicyTo     string   `json:"policy_to,omitempty"`
}

// DiffSummary counts the categories of a report diff.
type DiffSummary struct {
	New              int    `json:"new"`
	Fixed            int    `json:"fixed"`
	Unverified       int    `json:"unverified"`
	Changed          int    `json:"changed"`
	Unchanged        int    `json:"unchanged"`
	NewMaxSeverity   string `json:"new_max_severity"`
	FixedMaxSeverity string `json:"fixed_max_severity"`
}

// ReportDiff is the result of comparing two agentsec.report/v1 reports by
// finding fingerprint (the same identity used by --baseline).
type ReportDiff struct {
	Schema     string          `json:"schema"`
	New        []Finding       `json:"new"`
	Fixed      []Finding       `json:"fixed"`
	Unverified []Finding       `json:"unverified"`
	Changed    []FindingChange `json:"changed"`
	Unchanged  int             `json:"unchanged"`
	Summary    DiffSummary     `json:"summary"`
}

func policyLabel(f Finding) string {
	if f.Policy == nil {
		return ""
	}
	return f.Policy.Action + ":" + f.Policy.RuleID
}

// DiffReports compares two scan reports. "New" findings exist only in to,
// "fixed" findings require current coverage, and findings in both are "changed" when
// their severity or policy decision differs (otherwise unchanged).
func DiffReports(from, to Report) ReportDiff {
	fromSet := make(map[string][]Finding, len(from.Findings))
	toSet := make(map[string][]Finding, len(to.Findings))
	fromList := append([]Finding(nil), from.Findings...)
	toList := append([]Finding(nil), to.Findings...)
	ensureFingerprints(fromList)
	ensureFingerprints(toList)
	for _, f := range fromList {
		fromSet[f.Fingerprint] = append(fromSet[f.Fingerprint], f)
	}
	for _, f := range toList {
		toSet[f.Fingerprint] = append(toSet[f.Fingerprint], f)
	}
	// Identical findings share a fingerprint. Pair them from the most severe
	// down; unpaired occurrences are new or fixed.
	for _, set := range []map[string][]Finding{fromSet, toSet} {
		for _, list := range set {
			sort.SliceStable(list, func(i, j int) bool { return Rank(list[i].Severity) > Rank(list[j].Severity) })
		}
	}
	diff := ReportDiff{Schema: DiffSchema, New: []Finding{}, Fixed: []Finding{}, Changed: []FindingChange{}}
	diff.Summary.NewMaxSeverity = "none"
	diff.Summary.FixedMaxSeverity = "none"
	compare := func(fp string, f Finding, prev *Finding) {
		if prev == nil {
			diff.New = append(diff.New, f)
			diff.Summary.New++
			if Rank(f.Severity) > Rank(diff.Summary.NewMaxSeverity) {
				diff.Summary.NewMaxSeverity = f.Severity
			}
			return
		}
		ch := FindingChange{
			Fingerprint:  fp,
			Tool:         f.Tool,
			RuleID:       f.RuleID,
			Title:        f.Title,
			File:         f.File,
			Message:      f.Message,
			SeverityFrom: prev.Severity,
			SeverityTo:   f.Severity,
			PolicyFrom:   policyLabel(*prev),
			PolicyTo:     policyLabel(f),
		}
		if prev.Severity != f.Severity {
			ch.Changes = append(ch.Changes, "severity")
		}
		if ch.PolicyFrom != ch.PolicyTo {
			ch.Changes = append(ch.Changes, "policy")
		}
		if len(ch.Changes) > 0 {
			diff.Changed = append(diff.Changed, ch)
			diff.Summary.Changed++
		} else {
			diff.Unchanged++
			diff.Summary.Unchanged++
		}
	}
	for fp, list := range toSet {
		for i, f := range list {
			var prev *Finding
			if i < len(fromSet[fp]) {
				prev = &fromSet[fp][i]
			}
			compare(fp, f, prev)
		}
	}
	completed := completedTools(to.Tools)
	diff.Unverified = []Finding{}
	changed := map[string]bool{}
	if to.ChangedOnly != nil {
		for _, file := range to.ChangedOnly.Files {
			changed[normalizeRelPath(file)] = true
		}
	}
	var gone []Finding
	for fp, list := range fromSet {
		if n := len(toSet[fp]); n < len(list) {
			gone = append(gone, list[n:]...)
		}
	}
	for _, f := range gone {
		if !completed[f.Tool] || (to.ChangedOnly != nil && f.File != "" && !changed[normalizeRelPath(f.File)]) {
			diff.Unverified = append(diff.Unverified, f)
			diff.Summary.Unverified++
			continue
		}
		diff.Fixed = append(diff.Fixed, f)
		diff.Summary.Fixed++
		if Rank(f.Severity) > Rank(diff.Summary.FixedMaxSeverity) {
			diff.Summary.FixedMaxSeverity = f.Severity
		}
	}
	sortFindings := func(list []Finding) {
		sort.SliceStable(list, func(i, j int) bool {
			a, b := list[i], list[j]
			if a.Tool != b.Tool {
				return a.Tool < b.Tool
			}
			if a.RuleID != b.RuleID {
				return a.RuleID < b.RuleID
			}
			if a.File != b.File {
				return a.File < b.File
			}
			if a.Message != b.Message {
				return a.Message < b.Message
			}
			return a.Fingerprint < b.Fingerprint
		})
	}
	sortFindings(diff.New)
	sortFindings(diff.Fixed)
	sortFindings(diff.Unverified)
	sort.SliceStable(diff.Changed, func(i, j int) bool {
		a, b := diff.Changed[i], diff.Changed[j]
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Fingerprint < b.Fingerprint
	})
	return diff
}
