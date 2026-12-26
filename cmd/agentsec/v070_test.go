package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/version"
)

func sha256Hex(t *testing.T, path string) (string, int64) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), int64(len(b))
}

func buildTestSBOM(t *testing.T, dir string, versionStr string, files []string, tweak func(componentName string, c map[string]any)) {
	t.Helper()
	component := func(name, binary string) map[string]any {
		p := filepath.Join(dir, binary)
		hash, size := sha256Hex(t, p)
		return map[string]any{
			"type":    "application",
			"name":    name,
			"version": "1.2.3",
			"hashes":  []map[string]string{{"alg": "SHA-256", "content": hash}},
			"properties": []map[string]string{
				{"name": "agentsec:bundle-binary", "value": binary},
				{"name": "agentsec:size-bytes", "value": fmt.Sprintf("%d", size)},
			},
		}
	}
	meta := component("agentsec", files[0])
	if tweak != nil {
		tweak("agentsec", meta)
	}
	var comps []map[string]any
	for _, f := range files[1:] {
		c := component(strings.TrimSuffix(f, ".exe"), f)
		if tweak != nil {
			tweak(strings.TrimSuffix(f, ".exe"), c)
		}
		comps = append(comps, c)
	}
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"metadata":    map[string]any{"component": meta},
		"components":  comps,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "sbom.cdx.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"agentsec.exe": "launcher-binary", "mcpmap.exe": "mcpmap-binary", "aig.exe": "aig-binary"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	buildTestSBOM(t, dir, "0.7.0", []string{"agentsec.exe", "mcpmap.exe", "aig.exe"}, nil)
	var out, errBuf bytes.Buffer

	if code := run([]string{"verify", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec verify —") || !strings.Contains(out.String(), "--sbom") {
		t.Fatalf("verify help: %d %q", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", dir}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "verified 3/3 files against sbom.cdx.json") || !strings.Contains(out.String(), "OK        agentsec.exe") {
		t.Errorf("verify ok: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := run([]string{"verify", dir, "--json"}, nil, &out, &errBuf); code != 0 {
		t.Errorf("verify json code=%d", code)
	}
	var report struct {
		Schema  string `json:"schema"`
		OK      bool   `json:"ok"`
		Checked int    `json:"checked"`
		Failed  int    `json:"failed"`
		Files   []struct {
			Name   string `json:"name"`
			Binary string `json:"binary"`
			Status string `json:"status"`
		} `json:"files"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Schema != "agentsec.verify/v1" || !report.OK || report.Checked != 3 || report.Failed != 0 || len(report.Files) != 3 || report.Files[0].Binary != "agentsec.exe" || report.Files[1].Status != "ok" {
		t.Errorf("verify JSON = %s (%v)", out.String(), err)
	}

	// Tampered binary -> mismatch, exit 1, expected/actual hashes shown.
	if err := os.WriteFile(filepath.Join(dir, "mcpmap.exe"), []byte("tampered!"), 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"verify", dir}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "MISMATCH") || !strings.Contains(out.String(), "expected sha256") || !strings.Contains(out.String(), "FAILED: 1 of 3") {
		t.Errorf("verify tampered: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"verify", dir, "--json"}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), `"ok": false`) || !strings.Contains(out.String(), `"status": "mismatch"`) {
		t.Errorf("verify tampered json: code=%d out=%s", code, out.String())
	}

	// Missing binary.
	if err := os.Remove(filepath.Join(dir, "aig.exe")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"verify", dir}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "MISSING") {
		t.Errorf("verify missing: code=%d out=%q", code, out.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "aig.exe"), []byte("aig-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mcpmap.exe"), []byte("mcpmap-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Size-only mismatch: valid hash but wrong recorded size.
	buildTestSBOM(t, dir, "0.7.0", []string{"agentsec.exe", "mcpmap.exe", "aig.exe"}, func(name string, c map[string]any) {
		if name == "mcpmap" {
			c["properties"] = []map[string]string{
				{"name": "agentsec:bundle-binary", "value": "mcpmap.exe"},
				{"name": "agentsec:size-bytes", "value": "999999"},
			}
		}
	})
	out.Reset()
	if code := run([]string{"verify", dir}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "file size does not match") {
		t.Errorf("verify size mismatch: code=%d out=%q", code, out.String())
	}

	// Unsafe SBOM values are rejected without touching files outside the bundle.
	buildTestSBOM(t, dir, "0.7.0", []string{"agentsec.exe", "mcpmap.exe", "aig.exe"}, func(name string, c map[string]any) {
		if name == "aig" {
			c["properties"] = []map[string]string{{"name": "agentsec:bundle-binary", "value": "../outside.exe"}}
		}
	})
	out.Reset()
	if code := run([]string{"verify", dir}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "unsafe bundle-binary") {
		t.Errorf("verify unsafe binary: code=%d out=%q", code, out.String())
	}

	// Invalid SBOMs and CLI errors.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "sbom.cdx.json"), []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"verify", badDir}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "not valid JSON") {
		t.Errorf("verify bad sbom: code=%d err=%q", code, errBuf.String())
	}
	if err := os.WriteFile(filepath.Join(badDir, "sbom.cdx.json"), []byte(`{"bomFormat":"SPDX","components":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	if code := run([]string{"verify", badDir}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "want CycloneDX") {
		t.Errorf("verify wrong format: code=%d err=%q", code, errBuf.String())
	}
	if err := os.WriteFile(filepath.Join(badDir, "sbom.cdx.json"), []byte(`{"bomFormat":"CycloneDX","components":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	if code := run([]string{"verify", badDir}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "no components") {
		t.Errorf("verify empty sbom: code=%d err=%q", code, errBuf.String())
	}
	if err := os.Remove(filepath.Join(badDir, "sbom.cdx.json")); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	if code := run([]string{"verify", badDir, "--sbom", filepath.Join(dir, "missing.json")}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "read SBOM") {
		t.Errorf("verify missing sbom: code=%d err=%q", code, errBuf.String())
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"verify", "--bogus"}, "unknown flag"},
		{[]string{"verify", dir, dir}, "unexpected argument"},
		{[]string{"verify", "--sbom"}, "requires a file path"},
		{[]string{"verify", filepath.Join(dir, "missing-dir")}, "not found"},
	} {
		errBuf.Reset()
		if code := run(tc.args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("verify %v: code=%d err=%q (want %q)", tc.args, code, errBuf.String(), tc.want)
		}
	}
}

func TestInitCLI(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer

	if code := run([]string{"init", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec init —") || !strings.Contains(out.String(), ".github/workflows/agentsec.yml") {
		t.Fatalf("init help: code=%d out=%q", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", dir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	expected := []string{
		".agentsec/config.json", ".agentsec/tokens.json", ".agentsec/policy.yml", ".agentsec/.gitignore",
		".agentsec/README.md", ".github/workflows/agentsec.yml",
	}
	for _, rel := range expected {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Errorf("init did not create %s: %v", rel, err)
		}
	}
	// Tokens are valid, named roles and never echoed to stdout.
	tokensPath := filepath.Join(dir, ".agentsec", "tokens.json")
	rawTokens, _ := os.ReadFile(tokensPath)
	if strings.Contains(out.String(), "operator\"") && strings.Contains(out.String(), "token\"") {
		t.Errorf("init stdout should not dump tokens.json: %q", out.String())
	}
	var td struct {
		Tokens []struct {
			Name  string `json:"name"`
			Role  string `json:"role"`
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(rawTokens, &td); err != nil || len(td.Tokens) != 2 {
		t.Fatalf("tokens.json = %s (%v)", rawTokens, err)
	}
	for _, tok := range td.Tokens {
		if tok.Token == "" || strings.Contains(out.String(), tok.Token) {
			t.Errorf("token %s empty or leaked in stdout", tok.Name)
		}
	}
	auth, err := mcpserver.LoadTokensFile(tokensPath)
	if err != nil || !auth.Required() || auth.Describe() != "2 role tokens required" {
		t.Fatalf("generated tokens file invalid: %v %v", auth, err)
	}
	if p, ok := auth.Authenticate("Bearer " + td.Tokens[0].Token); !ok || p.Role != mcpserver.RoleOperator || p.Name != "operator" {
		t.Errorf("operator token auth = %+v %v", p, ok)
	}
	if p, ok := auth.Authenticate("Bearer " + td.Tokens[1].Token); !ok || p.Role != mcpserver.RoleViewer || p.Name != "ci-viewer" {
		t.Errorf("viewer token auth = %+v %v", p, ok)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(tokensPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("tokens.json mode = %v (err %v), want 0600", info.Mode().Perm(), err)
		}
	}
	// Config generated by init loads cleanly and matches the servers' schema.
	cfg, err := loadServerConfig(filepath.Join(dir, ".agentsec", "config.json"))
	if err != nil {
		t.Fatalf("init config invalid: %v", err)
	}
	if cfg.Workspace != "." || cfg.Listen != "127.0.0.1:8080" || cfg.HTTP != "127.0.0.1:8765" || cfg.TokensFile != ".agentsec/tokens.json" || cfg.AuditLog != ".agentsec/audit.jsonl" || cfg.Timeout != "2m" || cfg.RateLimit == nil || *cfg.RateLimit != 0 {
		t.Errorf("init config = %+v", cfg)
	}
	if cfg.TokenFile != "" || cfg.TLSCert != "" || cfg.ReadOnly == nil || *cfg.ReadOnly {
		t.Errorf("init config unexpected fields = %+v", cfg)
	}
	wf, _ := os.ReadFile(filepath.Join(dir, ".github", "workflows", "agentsec.yml"))
	for _, want := range []string{"uses: Amirhosseing/agentsec@v" + version.Version, "security-events: write", "pull-requests: write", "attestations: read", "actions: read", "fail-on: auto", "policy-file: .agentsec/policy.yml", "upload-baseline: \"true\"", "upload-sarif: \"true\"", "comment-pr: \"true\"", "verify-attestation: \"true\"", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"} {
		if !strings.Contains(string(wf), want) {
			t.Errorf("workflow missing %q:\n%s", want, wf)
		}
	}
	gitignore, _ := os.ReadFile(filepath.Join(dir, ".agentsec", ".gitignore"))
	if !strings.Contains(string(gitignore), "tokens.json") || !strings.Contains(string(gitignore), "audit.jsonl") {
		t.Errorf(".gitignore = %q", gitignore)
	}

	// Second run refuses to overwrite; --force regenerates tokens.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", dir}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "refusing to overwrite existing file(s)") || !strings.Contains(errBuf.String(), ".agentsec/tokens.json") {
		t.Errorf("init overwrite guard: code=%d err=%q", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", dir, "--force"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init --force: code=%d err=%q", code, errBuf.String())
	}
	rawTokens2, _ := os.ReadFile(tokensPath)
	if string(rawTokens2) == string(rawTokens) {
		t.Error("init --force should regenerate tokens")
	}

	// A pre-existing workflow alone also blocks without --force.
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, ".github", "workflows", "agentsec.yml"), []byte("name: mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	if code := run([]string{"init", dir2}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "refusing to overwrite") {
		t.Errorf("init existing workflow: code=%d err=%q", code, errBuf.String())
	}
	if data, _ := os.ReadFile(filepath.Join(dir2, ".github", "workflows", "agentsec.yml")); string(data) != "name: mine\n" {
		t.Error("init modified an existing workflow without --force")
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"init", filepath.Join(dir2, "missing")}, "does not exist"},
		{[]string{"init", "--bogus"}, "unknown flag"},
		{[]string{"init", dir2, dir}, "unexpected argument"},
	} {
		errBuf.Reset()
		if code := run(tc.args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("init %v: code=%d err=%q (want %q)", tc.args, code, errBuf.String(), tc.want)
		}
	}
}

func TestConfigCLI(t *testing.T) {
	dir := t.TempDir()
	writeFile := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	validTokens := writeFile("tokens.json", `{"tokens":[{"name":"v","role":"viewer","token":"vt"},{"name":"o","role":"operator","token":"ot"}]}`)
	work := t.TempDir()
	var out, errBuf bytes.Buffer

	// extractConfigFlag accepts both forms anywhere and rejects misuse.
	cleaned, path, err := extractConfigFlag([]string{"--listen", "x", "--config", "a.json", "--port"})
	if err != nil || path != "a.json" || strings.Join(cleaned, ",") != "--listen,x,--port" {
		t.Errorf("extractConfigFlag: %v %q %v", cleaned, path, err)
	}
	cleaned, path, err = extractConfigFlag([]string{"--config=b.json", "--stdio"})
	if err != nil || path != "b.json" || strings.Join(cleaned, ",") != "--stdio" {
		t.Errorf("extractConfigFlag= form: %v %q %v", cleaned, path, err)
	}
	for _, bad := range [][]string{{"--config"}, {"--config="}, {"--config", "--stdio"}, {"--config", "a", "--config", "b"}} {
		if _, _, err := extractConfigFlag(bad); err == nil {
			t.Errorf("extractConfigFlag(%v) should fail", bad)
		}
	}

	// Config validation errors.
	for _, tc := range []struct {
		name, content, want string
		args                []string
	}{
		{"badjson", "not json", "parse config", nil},
		{"unknown", `{"workspace":".","bogus":1}`, "unknown field", nil},
		{"trailing", `{"workspace":"."} {"x":1}`, "trailing", nil},
		{"both-tokens", `{"token_file":"a","tokens_file":"b"}`, "cannot both be set", nil},
		{"tls-half", `{"tls_cert":"cert.pem"}`, "tls_cert and tls_key must be set together", nil},
		{"bad-timeout", `{"timeout":"soon"}`, "invalid timeout", nil},
		{"negative-rate", `{"rate_limit":-1}`, "rate_limit must be a non-negative number", nil},
		{"empty-tool", `{"tools":["agentsec_tools"," "]}`, "is empty", nil},
		{"missing-file", "", "read config", []string{"--config", filepath.Join(dir, "nope.json")}},
		{"config-missing-value", "", "--config requires", []string{"--config"}},
		{"web-bad-listen-token", `{"listen":"bad","token_file":"` + strings.ReplaceAll(filepath.Join(dir, "missing-token"), `\`, `\\`) + `"}`, "read token file", nil},
	} {
		cfgPath := filepath.Join(dir, tc.name+".json")
		if tc.content != "" {
			if err := os.WriteFile(cfgPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		args := tc.args
		if args == nil {
			args = []string{"web", "--config", cfgPath}
		} else if len(args) > 0 && args[0] != "web" {
			args = append([]string{"web"}, args...)
		}
		errBuf.Reset()
		if code := run(args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("config %s: code=%d err=%q (want %q)", tc.name, code, errBuf.String(), tc.want)
		}
	}

	// Web config seeds flags; CLI flags override config values.
	webCfg := writeFile("web.json", `{"listen":"bad","token_file":"`+strings.ReplaceAll(validTokens, `\`, `\\`)+`"}`)
	errBuf.Reset()
	if code := run([]string{"web", "--config", webCfg}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "invalid --listen address") {
		t.Errorf("web config listen: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"web", "--listen", "127.0.0.1:0", "--config=" + webCfg, "--rate-limit", "0"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "invalid rate limit") {
		t.Errorf("web CLI rate-limit parse should fail before serving: code=%d err=%q", code, errBuf.String())
	}
	nonLoop := writeFile("nonloop.json", `{"listen":"0.0.0.0:0"}`)
	errBuf.Reset()
	if code := run([]string{"web", "--config", nonLoop}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "refusing to listen on non-loopback address") {
		t.Errorf("web config non-loopback without auth: code=%d err=%q", code, errBuf.String())
	}
	rateCfg := writeFile("rate.json", `{"listen":"bad","rate_limit":5,"tokens_file":"`+strings.ReplaceAll(validTokens, `\`, `\\`)+`"}`)
	errBuf.Reset()
	if code := run([]string{"web", "--config", rateCfg}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "invalid --listen address") {
		t.Errorf("web config tokens+rate: code=%d err=%q", code, errBuf.String())
	}
	missingTokensCfg := writeFile("missing-tokens.json", `{"tokens_file":"`+strings.ReplaceAll(filepath.Join(dir, "no-tokens.json"), `\`, `\\`)+`"}`)
	errBuf.Reset()
	if code := run([]string{"web", "--config", missingTokensCfg}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "tokens file") {
		t.Errorf("web config tokens file: code=%d err=%q", code, errBuf.String())
	}

	// MCP config: http from config conflicts with --stdio; non-loopback without auth is refused.
	httpCfg := writeFile("mcp-http.json", `{"http":"0.0.0.0:0","tokens_file":"`+strings.ReplaceAll(validTokens, `\`, `\\`)+`"}`)
	errBuf.Reset()
	if code := run([]string{"mcp", "serve", "--config", httpCfg, "--stdio"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "cannot be combined") {
		t.Errorf("mcp config http + --stdio: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"mcp", "serve", "--config", writeFile("mcp-open.json", `{"http":"0.0.0.0:0"}`)}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "refusing to listen on non-loopback address") {
		t.Errorf("mcp config non-loopback: code=%d err=%q", code, errBuf.String())
	}

	// MCP stdio config: workspace, read_only and tools come from the config file.
	empty := t.TempDir()
	stdioCfg := writeFile("mcp-stdio.json", fmt.Sprintf(`{"workspace":"%s","read_only":true,"tools":["agentsec_tools","agentsec_validate_preflight"],"timeout":"30s"}`, strings.ReplaceAll(work, `\`, `\\`)))
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}, "\n") + "\n"
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--bin-dir", empty, "mcp", "serve", "--config", stdioCfg}, strings.NewReader(input), &out, &errBuf); code != 0 {
		t.Fatalf("mcp stdio config: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "read-only, 2/13 tools") || !strings.Contains(errBuf.String(), "timeout 30s") {
		t.Errorf("mcp stdio config startup log = %q", errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 || !strings.Contains(lines[1], "agentsec_validate_preflight") || strings.Contains(lines[1], "agentsec_doctor") {
		t.Errorf("mcp stdio config tools/list = %q", out.String())
	}
	// CLI --tools overrides the config list.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--bin-dir", empty, "mcp", "serve", "--config", stdioCfg, "--tools", "agentsec_tools"}, strings.NewReader(input), &out, &errBuf); code != 0 || !strings.Contains(errBuf.String(), "read-only, 1/13 tools") {
		t.Errorf("mcp config + CLI override: code=%d err=%q", code, errBuf.String())
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 || strings.Contains(lines[1], "agentsec_validate_preflight") || !strings.Contains(lines[1], "agentsec_tools") {
		t.Errorf("mcp CLI override tools/list = %q", out.String())
	}
}

func TestRunPipelineCLIErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	errBuf.Reset()
	if code := run([]string{"run", "pipeline", "scope.yaml"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "--out-dir DIR is required for pipeline") {
		t.Errorf("pipeline without out-dir: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"run", "pipeline"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "usage: agentsec run pipeline") {
		t.Errorf("pipeline without scope: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"run", "nope"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "pipeline") {
		t.Errorf("unknown recipe message: code=%d err=%q", code, errBuf.String())
	}
	if code := run([]string{"help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec verify") || !strings.Contains(out.String(), "agentsec init") {
		t.Errorf("help missing new commands: %q", out.String())
	}
}
