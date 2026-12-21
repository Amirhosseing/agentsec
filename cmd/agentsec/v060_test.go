package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildScanFakes(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	for _, name := range []string{"agent-preflight", "preflight", "trustgate", "preflight-detect"} {
		writeFakeTool(t, binDir, name, "scanjson")
	}
	return binDir
}

func TestScanCLI(t *testing.T) {
	binDir := buildScanFakes(t)
	ws := t.TempDir()
	var out, errBuf bytes.Buffer

	if code := run([]string{"scan", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec scan —") || !strings.Contains(out.String(), "--sarif-output") {
		t.Fatalf("scan help: code=%d out=%q", code, out.String())
	}

	// JSON report: two findings (agent-preflight high + preflight medium) -> exit 2.
	out.Reset()
	errBuf.Reset()
	code := run([]string{"scan", ws, "--bin-dir", binDir, "--format", "json"}, nil, &out, &errBuf)
	if code != 2 {
		t.Fatalf("scan json exit=%d stderr=%q stdout=%s", code, errBuf.String(), out.String())
	}
	var report struct {
		Schema  string `json:"schema"`
		Version string `json:"version"`
		Root    string `json:"root"`
		FailOn  string `json:"fail_on"`
		Summary struct {
			ToolsRun     int    `json:"tools_run"`
			ToolsMissing int    `json:"tools_missing"`
			Findings     int    `json:"findings"`
			High         int    `json:"high"`
			Medium       int    `json:"medium"`
			MaxSeverity  string `json:"max_severity"`
			ExitCode     int    `json:"exit_code"`
		} `json:"summary"`
		Tools []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"tools"`
		Findings []struct {
			Tool     string `json:"tool"`
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			File     string `json:"file"`
			Line     int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("scan JSON output: %v\n%s", err, out.String())
	}
	if report.Schema != "agentsec.report/v1" || report.FailOn != "high" || report.Root == "" {
		t.Errorf("report header = %+v", report)
	}
	if report.Summary.ToolsRun != 4 || report.Summary.ToolsMissing != 1 || report.Summary.Findings != 2 || report.Summary.High != 1 || report.Summary.Medium != 1 || report.Summary.MaxSeverity != "high" || report.Summary.ExitCode != 2 {
		t.Errorf("summary = %+v", report.Summary)
	}
	if len(report.Tools) != 5 || report.Tools[4].Name != "aig" || report.Tools[4].Status != "missing" {
		t.Errorf("tools = %+v", report.Tools)
	}
	if len(report.Findings) != 2 || report.Findings[0].Tool != "agent-preflight" || report.Findings[0].RuleID != "mcp/plaintext-secret" || report.Findings[0].Severity != "high" || report.Findings[0].File != "app/.mcp.json" || report.Findings[0].Line != 7 {
		t.Errorf("findings = %+v", report.Findings)
	}
	if report.Findings[1].Tool != "preflight" || report.Findings[1].Severity != "medium" {
		t.Errorf("second finding = %+v", report.Findings[1])
	}

	// fail_on none/critical -> exit 0; text format.
	out.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--fail-on", "none"}, nil, &out, &errBuf); code != 0 {
		t.Errorf("fail-on none exit=%d", code)
	}
	text := out.String()
	for _, want := range []string{"AgentSec scan", "agent-preflight", "[high] agent-preflight mcp/plaintext-secret", "app/.mcp.json:7", "findings (2)", "summary: 2 findings", "exit code: 0"} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q:\n%s", want, text)
		}
	}
	out.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--format", "text", "--fail-on", "critical"}, nil, &out, &errBuf); code != 0 {
		t.Errorf("fail-on critical exit=%d", code)
	}

	// SARIF output.
	out.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--format", "sarif"}, nil, &out, &errBuf); code != 2 {
		t.Errorf("sarif exit=%d", code)
	}
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatalf("sarif JSON: %v\n%s", err, out.String())
	}
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || sarif.Runs[0].Tool.Driver.Name != "AgentSec" || len(sarif.Runs[0].Results) != 2 {
		t.Errorf("sarif = %+v", sarif)
	}
	if sarif.Runs[0].Results[0].RuleID != "agent-preflight:mcp/plaintext-secret" || sarif.Runs[0].Results[0].Level != "error" || sarif.Runs[0].Results[1].RuleID != "preflight:keycloak/bootstrap-admin" || sarif.Runs[0].Results[1].Level != "warning" {
		t.Errorf("sarif results = %+v", sarif.Runs[0].Results)
	}

	// --output and --sarif-output write both files.
	outDir := t.TempDir()
	reportFile := filepath.Join(outDir, "report.json")
	sarifFile := filepath.Join(outDir, "results.sarif")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--format", "json", "--output", reportFile, "--sarif-output", sarifFile}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("scan with outputs exit=%d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "report written to "+reportFile) || !strings.Contains(out.String(), "findings") {
		t.Errorf("scan output summary = %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "SARIF written to") {
		t.Errorf("scan stderr = %q", errBuf.String())
	}
	var fileReport map[string]any
	raw, err := os.ReadFile(reportFile)
	if err != nil || json.Unmarshal(raw, &fileReport) != nil || fileReport["schema"] != "agentsec.report/v1" {
		t.Errorf("report file = %v, %s", err, raw)
	}
	var fileSarif map[string]any
	raw, err = os.ReadFile(sarifFile)
	if err != nil || json.Unmarshal(raw, &fileSarif) != nil || fileSarif["version"] != "2.1.0" {
		t.Errorf("sarif file = %v, %s", err, raw)
	}

	// --tools subset.
	out.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--tools", "preflight", "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Errorf("tools subset exit=%d", code)
	}
	report = struct {
		Schema  string `json:"schema"`
		Version string `json:"version"`
		Root    string `json:"root"`
		FailOn  string `json:"fail_on"`
		Summary struct {
			ToolsRun     int    `json:"tools_run"`
			ToolsMissing int    `json:"tools_missing"`
			Findings     int    `json:"findings"`
			High         int    `json:"high"`
			Medium       int    `json:"medium"`
			MaxSeverity  string `json:"max_severity"`
			ExitCode     int    `json:"exit_code"`
		} `json:"summary"`
		Tools []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"tools"`
		Findings []struct {
			Tool     string `json:"tool"`
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			File     string `json:"file"`
			Line     int    `json:"line"`
		} `json:"findings"`
	}{}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Tools) != 1 || report.Tools[0].Name != "preflight" || report.Summary.Findings != 1 || report.Summary.ExitCode != 0 {
		t.Errorf("tools subset report = %+v (err %v)", report, err)
	}

	// A scanner that returns unparseable output makes the scan exit 1 (setup error).
	errBin := t.TempDir()
	writeFakeTool(t, errBin, "trustgate", "pass")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"scan", ws, "--bin-dir", errBin, "--tools", "trustgate"}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "exit code: 1") || !strings.Contains(out.String(), "trustgate") {
		t.Errorf("failing scanner exit=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Flag and argument errors.
	ctxFile := filepath.Join(ws, "ctx.json")
	if err := os.WriteFile(ctxFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"scan", ws, "--bin-dir", binDir, "--tools", "trustgate", "--repo", "acme/payments", "--trustgate-context", ctxFile, "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Errorf("trustgate context flags exit=%d stderr=%q", code, errBuf.String())
	}
	badCases := []struct {
		args []string
		want string
	}{
		{[]string{"scan", "--bogus"}, "unknown flag"},
		{[]string{"scan", ws, ws}, "unexpected argument"},
		{[]string{"scan", ws, "--format", "html"}, "invalid --format"},
		{[]string{"scan", ws, "--format"}, "requires text, json or sarif"},
		{[]string{"scan", ws, "--fail-on", "severe"}, "invalid fail_on"},
		{[]string{"scan", ws, "--fail-on"}, "requires critical"},
		{[]string{"scan", ws, "--tools", "catalog"}, "unknown scan tool"},
		{[]string{"scan", ws, "--tools"}, "requires a comma-separated list"},
		{[]string{"scan", ws, "--repo", "not-a-repo", "--bin-dir", binDir}, "repo must look like"},
		{[]string{"scan", ws, "--repo"}, "requires OWNER/REPO"},
		{[]string{"scan", ws, "--trustgate-context", filepath.Join(ws, "missing.json")}, "not a readable file"},
		{[]string{"scan", ws, "--timeout", "nope"}, "invalid --timeout"},
		{[]string{"scan", ws, "--output"}, "requires a file path"},
		{[]string{"scan", ws, "--sarif-output"}, "requires a file path"},
		{[]string{"scan", filepath.Join(ws, "missing")}, "not a directory"},
	}
	for _, bc := range badCases {
		errBuf.Reset()
		out.Reset()
		if code := run(bc.args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), bc.want) {
			t.Errorf("scan args %v: code=%d err=%q (want %q)", bc.args, code, errBuf.String(), bc.want)
		}
	}
}

func TestTLSHealthcheckAndTokensFlags(t *testing.T) {
	// Healthcheck against a TLS server with --ca trusts a private certificate.
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"web", "healthcheck", "--url", ts.URL + "/healthz", "--ca", caFile, "--timeout", "3s"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ok "+ts.URL+"/healthz") {
		t.Errorf("healthcheck --ca: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Without --ca the self-signed certificate is rejected.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"web", "healthcheck", "--url", ts.URL + "/healthz", "--timeout", "3s"}, nil, &out, &errBuf); code != 1 {
		t.Errorf("healthcheck without --ca: code=%d err=%q", code, errBuf.String())
	}
	notPEM := filepath.Join(dir, "notpem.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"web", "healthcheck", "--ca"}, "requires a PEM certificate file"},
		{[]string{"web", "healthcheck", "--ca", filepath.Join(dir, "missing.pem"), "--url", ts.URL}, "read --ca"},
		{[]string{"web", "healthcheck", "--ca", notPEM, "--url", ts.URL}, "no PEM certificates"},
		// Web TLS/tokens flag validation.
		{[]string{"web", "--tokens-file"}, "requires a path"},
		{[]string{"web", "--tokens-file="}, "requires a path"},
		{[]string{"web", "--tokens-file", filepath.Join(dir, "missing.json")}, "tokens file"},
		{[]string{"web", "--tokens-file", notPEM, "--token", "x"}, "cannot be combined"},
		{[]string{"web", "--tokens-file", notPEM, "--token-file", notPEM}, "cannot be combined"},
		{[]string{"web", "--tls-cert"}, "requires a PEM certificate file"},
		{[]string{"web", "--tls-key"}, "requires a PEM private key file"},
		{[]string{"web", "--tls-cert", filepath.Join(dir, "missing.pem")}, "together"},
		{[]string{"web", "--tls-cert", notPEM, "--tls-key", notPEM}, "load TLS certificate/key"},
		// MCP serve TLS/tokens flag validation.
		{[]string{"mcp", "serve", "--tokens-file"}, "requires a path"},
		{[]string{"mcp", "serve", "--tokens-file", filepath.Join(dir, "missing.json")}, "tokens file"},
		{[]string{"mcp", "serve", "--tokens-file", notPEM, "--token", "x"}, "cannot be combined"},
		{[]string{"mcp", "serve", "--tls-cert"}, "requires a PEM certificate file"},
		{[]string{"mcp", "serve", "--tls-key"}, "requires a PEM private key file"},
		{[]string{"mcp", "serve", "--tls-key", filepath.Join(dir, "missing.pem")}, "together"},
		{[]string{"mcp", "serve", "--http", "0.0.0.0:0", "--tls-cert", notPEM, "--tls-key", notPEM}, "load TLS certificate/key"},
		// Non-loopback MCP listen with a valid tokens file is allowed to pass
		// the auth gate and instead fails later on the bad token file / TLS.
	} {
		errBuf.Reset()
		if code := run(c.args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), c.want) {
			t.Errorf("args %v: code=%d err=%q (want %q)", c.args, code, errBuf.String(), c.want)
		}
	}

	// resolveAuth: tokens-file is mutually exclusive with env tokens.
	tokensPath := filepath.Join(dir, "tokens.json")
	valid := `{"tokens":[{"name":"viewer","role":"viewer","token":"v-token"},{"name":"ops","role":"operator","token":"o-token"}]}`
	if err := os.WriteFile(tokensPath, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := resolveAuth("", false, "", false, tokensPath, true, "AGENTSEC_WEB_TOKEN")
	if err != nil || !auth.Required() || auth.Describe() != "2 role tokens required" {
		t.Fatalf("resolveAuth tokens file: %v %v", auth, err)
	}
	if p, ok := auth.Authenticate("Bearer v-token"); !ok || p.Name != "viewer" || p.Role != "viewer" {
		t.Errorf("tokens authenticate = %+v %v", p, ok)
	}
	t.Setenv("AGENTSEC_WEB_TOKEN", "env-token")
	if _, err := resolveAuth("", false, "", false, tokensPath, true, "AGENTSEC_WEB_TOKEN"); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Errorf("tokens file + env token err = %v", err)
	}
	if a, err := resolveAuth("", false, "", false, "", false, "AGENTSEC_WEB_TOKEN"); err != nil || !a.Required() {
		t.Errorf("single token from env: %v %v", a, err)
	}
	t.Setenv("AGENTSEC_WEB_TOKEN", "")
	if a, err := resolveAuth("", false, "", false, "", false, "AGENTSEC_WEB_TOKEN"); err != nil || a != nil {
		t.Errorf("no token: %v %v", a, err)
	}
}
