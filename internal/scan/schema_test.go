package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// validateSchema is a small JSON Schema (draft 2020-12 subset) validator used
// only by tests. It supports the keywords used by schemas/agentsec.report.v1.schema.json:
// type, required, properties, items, enum, const, pattern, minimum and maximum.
func validateSchema(schema map[string]any, value any, path string) error {
	if want, ok := schema["const"]; ok {
		if !scalarEqual(want, value) {
			return fmt.Errorf("%s: value %v does not equal const %v", path, value, want)
		}
	}
	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if scalarEqual(e, value) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value %v not in enum %v", path, value, enum)
		}
	}
	if typ, ok := schema["type"]; ok {
		types, ok := typ.([]any)
		if !ok {
			types = []any{typ}
		}
		matched := false
		for _, t := range types {
			switch t {
			case "object":
				_, matched = value.(map[string]any)
			case "array":
				_, matched = value.([]any)
			case "string":
				_, matched = value.(string)
			case "boolean":
				_, matched = value.(bool)
			case "integer":
				switch n := value.(type) {
				case float64:
					matched = n == float64(int64(n))
				case int:
					matched = true
				case int64:
					matched = true
				}
			case "number":
				switch value.(type) {
				case float64, int, int64:
					matched = true
				}
			case "null":
				matched = value == nil
			}
			if matched {
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %v has the wrong type (want %v)", path, value, typ)
		}
	}
	if s, ok := value.(string); ok {
		if pattern, ok := schema["pattern"].(string); ok {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("%s: invalid schema pattern %q: %v", path, pattern, err)
			}
			if !re.MatchString(s) {
				return fmt.Errorf("%s: %q does not match pattern %q", path, s, pattern)
			}
		}
	}
	if f, ok := value.(float64); ok {
		if min, ok := schema["minimum"].(float64); ok && f < min {
			return fmt.Errorf("%s: %v < minimum %v", path, f, min)
		}
		if max, ok := schema["maximum"].(float64); ok && f > max {
			return fmt.Errorf("%s: %v > maximum %v", path, f, max)
		}
	}
	if obj, ok := value.(map[string]any); ok {
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				name := r.(string)
				if _, present := obj[name]; !present {
					return fmt.Errorf("%s: missing required property %q", path, name)
				}
			}
		}
		if props, ok := schema["properties"].(map[string]any); ok {
			for name, raw := range props {
				sub, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if v, present := obj[name]; present {
					if err := validateSchema(sub, v, path+"."+name); err != nil {
						return err
					}
				}
			}
		}
	}
	if arr, ok := value.([]any); ok {
		if items, ok := schema["items"].(map[string]any); ok {
			for i, v := range arr {
				if err := validateSchema(items, v, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func scalarEqual(a, b any) bool {
	if af, aok := toFloat(a); aok {
		if bf, bok := toFloat(b); bok {
			return af == bf
		}
	}
	return fmt.Sprintf("%T:%v", a, a) == fmt.Sprintf("%T:%v", b, b)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

func loadReportSchema(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "schemas", "agentsec.report.v1.schema.json"))
	if err != nil {
		t.Fatalf("read report schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("parse report schema: %v", err)
	}
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected schema $schema: %v", schema["$schema"])
	}
	return schema
}

func validateReportJSON(t *testing.T, schema map[string]any, report Report) {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if err := validateSchema(schema, doc, "$"); err != nil {
		t.Fatalf("report does not match schemas/agentsec.report.v1.schema.json: %v", err)
	}
}

func TestReportMatchesPublishedSchema(t *testing.T) {
	schema := loadReportSchema(t)
	root := setupWorkspace(t)
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}

	// 1) Plain report.
	first, err := Run(context.Background(), baseOpts(root, defaultFake()))
	if err != nil {
		t.Fatal(err)
	}
	validateReportJSON(t, schema, first)

	// 2) Policy report with overrides, suppressions, path thresholds and failing findings.
	writePolicy(t, root, `version: agentsec.policy/v1
fail_on: high
paths:
  - pattern: "app/**"
    fail_on: critical
rules:
  - id: allow-trustgate
    owner: sec@example.com
    expires: 2099-01-01
    reason: synthetic
    tool: trustgate
  - id: downgrade-aig
    owner: sec@example.com
    expires: 2099-01-01
    tool: aig
    severity: low
`)
	optsPolicy := baseOpts(root, defaultFake())
	optsPolicy.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	optsPolicy.FailOn = "medium"
	withPolicy, err := Run(context.Background(), optsPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if withPolicy.Summary.Failing == 0 || withPolicy.Summary.Suppressed == 0 || withPolicy.Summary.Overridden == 0 {
		t.Fatalf("fixture report should exercise failing, suppressed and overridden findings: %+v", withPolicy.Summary)
	}
	validateReportJSON(t, schema, withPolicy)

	// 3) Baseline + policy report (status new/existing, baseline block, policy block).
	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	writeJSONFile(t, baselinePath, first)
	optsBaseline := baseOpts(root, defaultFake())
	optsBaseline.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	optsBaseline.BaselineFile = baselinePath
	withBaseline, err := Run(context.Background(), optsBaseline)
	if err != nil {
		t.Fatal(err)
	}
	if withBaseline.Baseline == nil || withBaseline.Policy == nil {
		t.Fatalf("baseline/policy blocks missing")
	}
	validateReportJSON(t, schema, withBaseline)

	// 4) Expired policy rule report (expired array + warnings present).
	writePolicy(t, root, `version: agentsec.policy/v1
rules:
  - id: expired-rule
    owner: sec@example.com
    expires: 2020-01-01
    tool: aig
`)
	optsExpired := baseOpts(root, defaultFake())
	optsExpired.Now = func() time.Time { return time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC) }
	optsExpired.PolicyFile = filepath.Join(root, ".agentsec", "policy.yml")
	withExpired, err := Run(context.Background(), optsExpired)
	if err != nil {
		t.Fatal(err)
	}
	if withExpired.Policy == nil || len(withExpired.Policy.Expired) != 1 || len(withExpired.Policy.Warnings) != 1 {
		t.Fatalf("expired policy block = %+v", withExpired.Policy)
	}
	validateReportJSON(t, schema, withExpired)
}

func TestValidatorRejectsBadDocuments(t *testing.T) {
	schema := loadReportSchema(t)
	base := map[string]any{
		"schema": "agentsec.report/v1", "version": "0.8.0", "generated_at": "2026-12-27T00:00:00Z",
		"root": "/tmp/x", "fail_on": "high",
		"summary": map[string]any{
			"tools_run": 1, "tools_no_targets": 0, "tools_missing": 0, "tools_error": 0, "findings": 1,
			"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "max_severity": "high",
			"fail_on": "high", "exit_code": 2,
		},
		"tools": []any{},
		"findings": []any{map[string]any{
			"tool": "aig", "rule_id": "AIG-001", "severity": "high", "fingerprint": "0123456789abcdef0123456789abcdef",
		}},
	}
	if err := validateSchema(schema, base, "$"); err != nil {
		t.Fatalf("valid minimal document rejected: %v", err)
	}
	mutate := func(fn func(doc map[string]any)) error {
		raw, _ := json.Marshal(base)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		fn(doc)
		raw, _ = json.Marshal(doc)
		_ = json.Unmarshal(raw, &doc)
		return validateSchema(schema, doc, "$")
	}
	cases := map[string]func(map[string]any){
		"bad schema const":    func(d map[string]any) { d["schema"] = "agentsec.report/v2" },
		"missing root":        func(d map[string]any) { delete(d, "root") },
		"bad exit code":       func(d map[string]any) { d["summary"].(map[string]any)["exit_code"] = 3 },
		"negative findings":   func(d map[string]any) { d["summary"].(map[string]any)["findings"] = -1 },
		"bad severity":        func(d map[string]any) { d["findings"].([]any)[0].(map[string]any)["severity"] = "urgent" },
		"bad fingerprint":     func(d map[string]any) { d["findings"].([]any)[0].(map[string]any)["fingerprint"] = "XYZ" },
		"missing fingerprint": func(d map[string]any) { delete(d["findings"].([]any)[0].(map[string]any), "fingerprint") },
		"bad policy action": func(d map[string]any) {
			d["findings"].([]any)[0].(map[string]any)["policy"] = map[string]any{"rule_id": "r", "action": "ignore", "owner": "o", "expires": "2030-01-01"}
		},
		"policy missing file": func(d map[string]any) {
			d["policy"] = map[string]any{"version": "agentsec.policy/v1", "rules": 0, "path_rules": 0, "suppressed": 0, "overridden": 0, "expired": []any{}}
		},
	}
	for name, fn := range cases {
		if err := mutate(fn); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}
