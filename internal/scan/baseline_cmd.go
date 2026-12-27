package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BaselineFileName is the default report filename used by `agentsec baseline`.
const BaselineFileName = ".agentsec/baseline-report.json"

// LoadBaselineReport reads a complete agentsec.report/v1 document from disk
// (unlike LoadBaseline, which only returns the fingerprint set).
func LoadBaselineReport(path string) (Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Report{}, fmt.Errorf("baseline report %q: %v", path, err)
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return Report{}, fmt.Errorf("baseline report %q is not valid JSON: %v", path, err)
	}
	if rep.Schema != Schema {
		return Report{}, fmt.Errorf("baseline report %q has schema %q, want %q", path, rep.Schema, Schema)
	}
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	ensureFingerprints(rep.Findings)
	return rep, nil
}

// SaveBaselineReport writes a report atomically as agentsec.report/v1 JSON.
func SaveBaselineReport(path string, report Report) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".baseline-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		_ = tmp.Close()
		return err
	}
	data = append(data, '\n')
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// BaselineExpiry describes whether a baseline report is expired relative to now.
func BaselineExpiry(rep Report, now time.Time) (expired bool, expiresAt time.Time, hasExpiry bool) {
	if rep.BaselineMeta == nil || rep.BaselineMeta.ExpiresAt == "" {
		return false, time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, rep.BaselineMeta.ExpiresAt)
	if err != nil {
		return true, time.Time{}, true
	}
	return now.After(t), t, true
}

// BaselineStatus is the human/JSON status block for `agentsec baseline status`.
type BaselineStatus struct {
	File         string `json:"file"`
	Exists       bool   `json:"exists"`
	Schema       string `json:"schema,omitempty"`
	GeneratedAt  string `json:"generated_at,omitempty"`
	Findings     int    `json:"findings"`
	Expired      bool   `json:"expired"`
	HasExpiry    bool   `json:"has_expiry"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
	MaxSeverity  string `json:"max_severity,omitempty"`
	Valid        bool   `json:"valid"`
	ErrorMessage string `json:"error,omitempty"`
}

// InspectBaseline returns a status summary of a baseline report file.
func InspectBaseline(path string, now time.Time) BaselineStatus {
	st := BaselineStatus{File: path, MaxSeverity: "none"}
	rep, err := LoadBaselineReport(path)
	if err != nil {
		st.Valid = false
		st.ErrorMessage = err.Error()
		return st
	}
	st.Exists = true
	st.Valid = true
	st.Schema = rep.Schema
	st.GeneratedAt = rep.GeneratedAt
	st.Findings = len(rep.Findings)
	expired, expiresAt, hasExpiry := BaselineExpiry(rep, now)
	st.Expired = expired
	st.HasExpiry = hasExpiry
	if hasExpiry {
		st.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	}
	if rep.BaselineMeta != nil {
		st.CreatedAt = rep.BaselineMeta.CreatedAt
	}
	for _, f := range rep.Findings {
		if Rank(f.Severity) > Rank(st.MaxSeverity) {
			st.MaxSeverity = f.Severity
		}
	}
	return st
}

// SetBaselineExpiry updates a baseline report's created/expires metadata and
// writes it back atomically. A zero ttl clears the expiry.
func SetBaselineExpiry(path string, createdAt, expiresAt time.Time, hasExpiry bool) error {
	rep, err := LoadBaselineReport(path)
	if err != nil {
		return err
	}
	if rep.BaselineMeta == nil {
		rep.BaselineMeta = &BaselineReportMeta{}
	}
	if createdAt.IsZero() && rep.BaselineMeta.CreatedAt == "" {
		rep.BaselineMeta.CreatedAt = rep.GeneratedAt
	} else if !createdAt.IsZero() {
		rep.BaselineMeta.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	}
	if hasExpiry {
		rep.BaselineMeta.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	} else {
		rep.BaselineMeta.ExpiresAt = ""
	}
	return SaveBaselineReport(path, rep)
}

// PruneBaseline removes findings from a baseline report, writing the pruned
// report atomically. When onlyFingerprints is empty the entire baseline is
// cleared (an empty baseline report).
func PruneBaseline(path string, onlyFingerprints map[string]bool) error {
	rep, err := LoadBaselineReport(path)
	if err != nil {
		return err
	}
	var kept []Finding
	if len(onlyFingerprints) > 0 {
		for _, f := range rep.Findings {
			if onlyFingerprints[f.Fingerprint] {
				kept = append(kept, f)
			}
		}
	}
	rep.Findings = kept
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	recomputeSummary(&rep)
	return SaveBaselineReport(path, rep)
}

func recomputeSummary(rep *Report) {
	s := Summary{FailOn: rep.FailOn, MaxSeverity: "none"}
	for _, f := range rep.Findings {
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
		if Rank(f.Severity) > Rank(s.MaxSeverity) {
			s.MaxSeverity = f.Severity
		}
	}
	rep.Summary = s
}

// CompareBaseline returns a ReportDiff between the stored baseline and a new report.
func CompareBaseline(baselinePath string, current Report) (ReportDiff, error) {
	from, err := LoadBaselineReport(baselinePath)
	if err != nil {
		return ReportDiff{}, err
	}
	return DiffReports(from, current), nil
}

// BaselineFindingIDs returns a sorted list of baseline finding fingerprints.
func BaselineFindingIDs(path string) ([]string, error) {
	rep, err := LoadBaselineReport(path)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		ids = append(ids, f.Fingerprint)
	}
	sort.Strings(ids)
	return ids, nil
}

// BaselineReportPath resolves a baseline file path relative to a root dir.
func BaselineReportPath(root, given string) string {
	if strings.TrimSpace(given) == "" {
		return filepath.Join(root, filepath.FromSlash(BaselineFileName))
	}
	if filepath.IsAbs(given) {
		return filepath.Clean(given)
	}
	return filepath.Join(root, given)
}

// WriteJSONDocument writes an arbitrary JSON value as indented JSON atomically.
func WriteJSONDocument(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".doc-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		_ = tmp.Close()
		return err
	}
	data = append(data, '\n')
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// PrintBaselineStatus renders a one-line baseline status for text output.
func PrintBaselineStatus(st BaselineStatus) string {
	if !st.Exists {
		if st.ErrorMessage != "" {
			return fmt.Sprintf("baseline %s: not usable (%s)", st.File, st.ErrorMessage)
		}
		return fmt.Sprintf("baseline %s: does not exist", st.File)
	}
	line := fmt.Sprintf("baseline %s: %d findings, generated %s, max severity %s", st.File, st.Findings, st.GeneratedAt, st.MaxSeverity)
	if st.HasExpiry {
		if st.Expired {
			line += fmt.Sprintf(", EXPIRED (expires %s)", st.ExpiresAt)
		} else {
			line += fmt.Sprintf(", expires %s", st.ExpiresAt)
		}
	} else {
		line += ", no expiry"
	}
	return line
}
