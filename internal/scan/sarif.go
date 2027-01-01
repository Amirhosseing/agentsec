package scan

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/agentsec/internal/version"
)

// SARIFDocument is a minimal SARIF 2.1.0 log with a single run produced by
// AgentSec that merges findings from every scanner.
type SARIFDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun is one SARIF run.
type SARIFRun struct {
	Tool              SARIFTool               `json:"tool"`
	AutomationDetails *SARIFAutomationDetails `json:"automationDetails,omitempty"`
	Properties        map[string]any          `json:"properties,omitempty"`
	Results           []SARIFResult           `json:"results"`
	Invocations       []SARIFInvocation       `json:"invocations,omitempty"`
}

// SARIFTool describes the driver (agentsec).
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver is the tool component.
type SARIFDriver struct {
	Name            string         `json:"name"`
	FullName        string         `json:"fullName,omitempty"`
	Version         string         `json:"version"`
	SemanticVersion string         `json:"semanticVersion,omitempty"`
	InformationURI  string         `json:"informationUri"`
	Rules           []SARIFRule    `json:"rules"`
	Properties      map[string]any `json:"properties,omitempty"`
}

// SARIFRule is one reporting descriptor.
type SARIFRule struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name,omitempty"`
	ShortDescription     SARIFMessage     `json:"shortDescription"`
	FullDescription      *SARIFMessage    `json:"fullDescription,omitempty"`
	Help                 *SARIFMessage    `json:"help,omitempty"`
	HelpURI              string           `json:"helpUri,omitempty"`
	DefaultConfiguration *SARIFRuleConfig `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any   `json:"properties,omitempty"`
}

// SARIFRuleConfig carries a default result level.
type SARIFRuleConfig struct {
	Level string `json:"level"`
}

// SARIFMessage is a message/text object.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFResult is one finding.
type SARIFResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             SARIFMessage       `json:"message"`
	Locations           []SARIFLocation    `json:"locations,omitempty"`
	PartialFingerprints map[string]string  `json:"partialFingerprints,omitempty"`
	Suppressions        []SARIFSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

// SARIFSuppression marks a result already present in the baseline report.
type SARIFSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

// SARIFLocation points at a source file.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation couples an artifact URI with an optional region.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

// SARIFArtifactLocation identifies a file by URI.
type SARIFArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// SARIFRegion carries a 1-based line number.
type SARIFRegion struct {
	StartLine int `json:"startLine,omitempty"`
}

// SARIFAutomationDetails identifies the run.
type SARIFAutomationDetails struct {
	ID string `json:"id"`
}

// SARIFInvocation records whether the run succeeded.
type SARIFInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	CommandLine         string `json:"commandLine,omitempty"`
}

// noFileURI is the location of findings that no scanner tied to a file.
const noFileURI = "no file associated with this finding"

// SARIF converts the report to SARIF 2.1.0. Rules are deduplicated and keyed
// as "<tool>:<rule_id>" so identically named rules from different scanners
// never collide; every finding keeps its unified severity in properties.
func SARIF(r Report) SARIFDocument {
	const rulePrefix = "https://github.com/Amirhosseing/agentsec"
	ver := r.Version
	if ver == "" {
		ver = version.Version
	}

	// GitHub code scanning ranks security alerts by the rule's numeric
	// security-severity. A rule takes the score of its most severe finding.
	securitySeverity := map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}
	ruleRank := map[string]int{}
	ruleIndex := map[string]int{}
	var rules []SARIFRule

	levelFor := func(sev string) string {
		switch sev {
		case "critical", "high":
			return "error"
		case "medium":
			return "warning"
		default:
			return "note"
		}
	}

	results := make([]SARIFResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		ruleKey := f.Tool + ":" + f.RuleID
		idx, ok := ruleIndex[ruleKey]
		if !ok {
			title := f.Title
			if title == "" {
				title = f.RuleID
			}
			props := map[string]any{
				"tool":     f.Tool,
				"ruleId":   f.RuleID,
				"severity": f.Severity,
				"tags":     []string{"security", "agent-security", f.Tool, f.Severity},
			}
			if f.Suggestion != "" {
				props["suggestion"] = f.Suggestion
			}
			def := SARIFRule{
				ID:                   ruleKey,
				Name:                 ruleKey,
				ShortDescription:     SARIFMessage{Text: title},
				FullDescription:      &SARIFMessage{Text: strings.TrimSpace(title + " (" + f.Tool + " " + f.RuleID + ")")},
				Help:                 &SARIFMessage{Text: firstNonEmpty(f.Suggestion, title)},
				DefaultConfiguration: &SARIFRuleConfig{Level: levelFor(f.Severity)},
				Properties:           props,
			}
			idx = len(rules)
			ruleIndex[ruleKey] = idx
			rules = append(rules, def)
		}
		if score := securitySeverity[f.Severity]; score != "" && Rank(f.Severity) > ruleRank[ruleKey] {
			ruleRank[ruleKey] = Rank(f.Severity)
			rules[idx].Properties["security-severity"] = score
		}
		msg := firstNonEmpty(f.Message, f.Title, f.RuleID)
		if f.Suggestion != "" {
			msg += " (fix: " + f.Suggestion + ")"
		}
		res := SARIFResult{
			RuleID:    ruleKey,
			RuleIndex: idx,
			Level:     levelFor(f.Severity),
			Message:   SARIFMessage{Text: msg},
			Properties: map[string]any{
				"tool":     f.Tool,
				"ruleId":   f.RuleID,
				"severity": f.Severity,
			},
		}
		if f.Fingerprint != "" {
			res.PartialFingerprints = map[string]string{"agentsec/v1": f.Fingerprint}
		}
		if f.Status != "" {
			res.Properties["baselineStatus"] = f.Status
		}
		if f.Status == "existing" {
			res.Suppressions = []SARIFSuppression{{Kind: "external", Justification: "finding present in the baseline report"}}
		}
		if f.Fails {
			res.Properties["fails"] = true
		}
		if f.Policy != nil {
			policyProps := map[string]any{
				"ruleId":  f.Policy.RuleID,
				"action":  f.Policy.Action,
				"owner":   f.Policy.Owner,
				"expires": f.Policy.Expires,
			}
			if f.Policy.Reason != "" {
				policyProps["reason"] = f.Policy.Reason
			}
			if f.Policy.OriginalSeverity != "" {
				policyProps["originalSeverity"] = f.Policy.OriginalSeverity
				res.Properties["originalSeverity"] = f.Policy.OriginalSeverity
			}
			res.Properties["policy"] = policyProps
			if f.Policy.Action == "allow" {
				res.Suppressions = append(res.Suppressions, SARIFSuppression{
					Kind:          "external",
					Justification: fmt.Sprintf("allowed by policy rule %s (owner %s, expires %s)", f.Policy.RuleID, f.Policy.Owner, f.Policy.Expires),
				})
			}
		}
		if f.File != "" {
			loc := SARIFLocation{PhysicalLocation: SARIFPhysicalLocation{
				ArtifactLocation: SARIFArtifactLocation{URI: sarifURI(f.File)},
			}}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &SARIFRegion{StartLine: f.Line}
			}
			res.Locations = []SARIFLocation{loc}
		} else {
			// GitHub code scanning shows only results that have a location.
			res.Locations = []SARIFLocation{{PhysicalLocation: SARIFPhysicalLocation{
				ArtifactLocation: SARIFArtifactLocation{URI: sarifURI(noFileURI)},
			}}}
		}
		// GitHub's uploader derives this key from the source line. It skips
		// results without a line, so give those a stable value.
		if f.Fingerprint != "" && (f.File == "" || f.Line <= 0) {
			res.PartialFingerprints["primaryLocationLineHash"] = f.Fingerprint
		}
		results = append(results, res)
	}
	if rules == nil {
		rules = []SARIFRule{}
	}

	doc := SARIFDocument{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{{
			Tool: SARIFTool{Driver: SARIFDriver{
				Name:            "AgentSec",
				FullName:        "AgentSec - Agent Security Stack",
				Version:         ver,
				SemanticVersion: strings.TrimPrefix(ver, "v"),
				InformationURI:  rulePrefix,
				Rules:           rules,
			}},
			AutomationDetails: &SARIFAutomationDetails{ID: "agentsec/scan"},
			Results:           results,
			Invocations: []SARIFInvocation{{
				ExecutionSuccessful: r.Summary.ExitCode != 1,
			}},
		}},
	}
	runProps := map[string]any{"failOn": r.FailOn, "findings": r.Summary.Findings, "exitCode": r.Summary.ExitCode}
	if r.Baseline != nil {
		runProps["baseline"] = map[string]any{
			"baselineFindings": r.Baseline.BaselineFindings,
			"new":              r.Baseline.New,
			"existing":         r.Baseline.Existing,
			"fixed":            r.Baseline.Fixed,
			"unverified":       r.Baseline.Unverified,
			"newMaxSeverity":   r.Baseline.NewMaxSeverity,
		}
	}
	if r.ChangedOnly != nil {
		runProps["changedOnly"] = map[string]any{"since": r.ChangedOnly.Since, "files": len(r.ChangedOnly.Files), "droppedFindings": r.ChangedOnly.DroppedFindings}
	}
	if r.Policy != nil {
		p := map[string]any{
			"file":       r.Policy.File,
			"version":    r.Policy.Version,
			"rules":      r.Policy.Rules,
			"pathRules":  r.Policy.PathRules,
			"suppressed": r.Policy.Suppressed,
			"overridden": r.Policy.Overridden,
			"expired":    r.Policy.Expired,
			"failing":    r.Summary.Failing,
		}
		if len(r.Policy.Warnings) > 0 {
			p["warnings"] = r.Policy.Warnings
		}
		runProps["policy"] = p
	}
	doc.Runs[0].Properties = runProps
	return doc
}

// sarifURI converts a root-relative path to a percent-safe URI reference.
// Slashes are preserved; spaces and control characters are escaped.
func sarifURI(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	var b strings.Builder
	for _, r := range p {
		switch {
		case r == ' ':
			b.WriteString("%20")
		case r == '%':
			b.WriteString("%25")
		case r == '#':
			b.WriteString("%23")
		case r == '?':
			b.WriteString("%3F")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ToolNames returns the sorted scanner names present in a report.
func ToolNames(r Report) []string {
	seen := map[string]bool{}
	var out []string
	for _, tr := range r.Tools {
		if !seen[tr.Name] {
			seen[tr.Name] = true
			out = append(out, tr.Name)
		}
	}
	sort.Strings(out)
	return out
}
