package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/version"
)

var (
	fakeBuildMu    sync.Mutex
	fakeBuildCache = map[string]string{}
	fakeCacheRoot  string
)

// TestMain removes the shared fake-tool build cache after all tests finish.
func TestMain(m *testing.M) {
	code := m.Run()
	if fakeCacheRoot != "" {
		_ = os.RemoveAll(fakeCacheRoot)
	}
	os.Exit(code)
}

func TestUsageVersionTools(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(nil, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec <tool>") {
		t.Errorf("no args: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Agent Catalog") {
		t.Errorf("help: code=%d", code)
	}
	out.Reset()
	if code := run([]string{"version"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec "+version.Version) {
		t.Errorf("version: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"version", "--json"}, nil, &out, &errBuf); code != 0 || json.Unmarshal(out.Bytes(), &map[string]string{}) != nil {
		t.Errorf("version json: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"nope"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "unknown command") {
		t.Errorf("unknown: code=%d", code)
	}
	errBuf.Reset()
	// tools with no binaries found -> 0/8 and 0 exit.
	empty := t.TempDir()
	t.Setenv("AGENTSEC_BIN_DIR", empty)
	out.Reset()
	if code := run([]string{"tools"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "0/8 tools available") {
		t.Errorf("tools empty: code=%d out=%q", code, out.String())
	}
	out.Reset()
	code := runWith([]string{"tools", "--json"}, cliEnv{stdout: &out, stderr: &errBuf, binDir: empty})
	if code != 0 {
		t.Fatalf("tools json code=%d", code)
	}
	var parsed struct {
		Tools []map[string]any `json:"tools"`
		Found int              `json:"found"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || len(parsed.Tools) != 8 || parsed.Found != 0 || parsed.Total != 8 {
		t.Errorf("tools json = %s", out.String())
	}
	if code := run([]string{"tools", "extra"}, nil, &out, &errBuf); code != 1 {
		t.Errorf("tools positional code=%d", code)
	}
	if code := run([]string{"tools", "--bad"}, nil, &out, &errBuf); code != 1 {
		t.Errorf("tools bad flag code=%d", code)
	}
	if code := run([]string{"tools", "-h"}, nil, &out, &errBuf); code != 0 {
		t.Errorf("tools help code=%d", code)
	}
}

func TestWebCLI(t *testing.T) {
	t.Setenv("AGENTSEC_WEB_TOKEN", "")
	var out, errBuf bytes.Buffer
	if code := run([]string{"web", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec web —") || !strings.Contains(out.String(), "Security model") || !strings.Contains(out.String(), "/api/tool/<name>") {
		t.Errorf("web --help: code=%d out=%q", code, out.String())
	}
	if code := run([]string{"web", "help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "healthcheck") {
		t.Errorf("web help: code=%d", code)
	}
	errBuf.Reset()
	if code := run([]string{"web", "healthcheck", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage: agentsec web healthcheck") {
		t.Errorf("web healthcheck help: code=%d out=%q", code, out.String())
	}

	// healthcheck probes a URL without a proxy and reports status.
	status := http.StatusOK
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"web", "healthcheck", "--url", ts.URL + "/healthz", "--timeout", "3s"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ok "+ts.URL+"/healthz") {
		t.Errorf("web healthcheck ok: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	status = http.StatusServiceUnavailable
	errBuf.Reset()
	if code := run([]string{"web", "healthcheck", "--url=" + ts.URL + "/healthz"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "HTTP 503") {
		t.Errorf("web healthcheck 503: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"web", "healthcheck", "--url", "http://127.0.0.1:1/healthz", "--timeout", "1s"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "agentsec: web healthcheck:") {
		t.Errorf("web healthcheck unreachable: code=%d err=%q", code, errBuf.String())
	}
	for _, bad := range [][]string{
		{"web", "healthcheck", "--url"},
		{"web", "healthcheck", "--timeout", "nope"},
		{"web", "healthcheck", "--bogus"},
	} {
		if code := run(bad, nil, &out, &errBuf); code != 1 {
			t.Errorf("%v: code=%d, want 1", bad, code)
		}
	}

	missingDir := filepath.Join(t.TempDir(), "missing")
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"web", "--read-only=true"}, "takes no value"},
		{[]string{"web", "--tools"}, "requires a comma-separated list"},
		{[]string{"web", "--tools", " , "}, "requires at least one tool name"},
		{[]string{"web", "--tools", "agentsec_nope"}, "unknown MCP tool"},
		{[]string{"web", "--listen"}, "requires an address"},
		{[]string{"web", "--listen", "bad"}, "invalid --listen address"},
		{[]string{"web", "--listen", "0.0.0.0:0"}, "refusing to listen on non-loopback address"},
		{[]string{"web", "--listen", ":0"}, "refusing to listen on non-loopback address"},
		{[]string{"web", "--listen", "0.0.0.0:0", "--token", "a", "--token-file", "b"}, "cannot be combined"},
		{[]string{"web", "--listen", "0.0.0.0:0", "--token-file", filepath.Join(t.TempDir(), "missing")}, "read token file"},
		{[]string{"web", "--timeout", "nope"}, "invalid --timeout"},
		{[]string{"web", "--workspace", missingDir}, "workspace"},
		{[]string{"web", "--workspace="}, "requires a directory"},
		{[]string{"web", "--listen", "127.0.0.1:0", "--read-only", "--tools", "agentsec_run_catalog"}, "disabled by --read-only"},
		{[]string{"web", "--audit-log"}, "requires a file path"},
		{[]string{"web", "--audit-log="}, "requires a file path"},
		{[]string{"web", "--rate-limit"}, "requires a positive number"},
		{[]string{"web", "--rate-limit", "0"}, "invalid rate limit"},
		{[]string{"web", "--rate-limit", "-1"}, "invalid rate limit"},
		{[]string{"web", "--rate-limit", "nope"}, "invalid rate limit"},
		{[]string{"web", "--rate-limit", "NaN"}, "invalid rate limit"},
		{[]string{"web", "--bogus"}, "unknown argument"},
		{[]string{"web", "extra"}, "unknown argument"},
	}
	for _, c := range cases {
		errBuf.Reset()
		if code := run(c.args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), c.want) {
			t.Errorf("args %v: code=%d err=%q (want %q)", c.args, code, errBuf.String(), c.want)
		}
	}
}

func TestMCPCLI(t *testing.T) {
	t.Setenv("AGENTSEC_MCP_TOKEN", "")
	var out, errBuf bytes.Buffer
	if code := run([]string{"mcp"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "agentsec mcp —") {
		t.Errorf("mcp help: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"mcp", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec_tools") || !strings.Contains(out.String(), "Safety model") {
		t.Errorf("mcp --help: code=%d out=%q", code, out.String())
	}
	if code := run([]string{"mcp", "nope"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "unknown mcp command") {
		t.Errorf("mcp unknown subcommand: code=%d err=%q", code, errBuf.String())
	}
	if code := run([]string{"mcp", "serve", "-h"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec mcp") {
		t.Errorf("mcp serve help: code=%d", code)
	}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"mcp", "serve", "--stdio", "--http", "127.0.0.1:1"}, "cannot be combined"},
		{[]string{"mcp", "serve", "--http", "bad"}, "invalid --http address"},
		{[]string{"mcp", "serve", "--http", "0.0.0.0:0"}, "refusing to listen on non-loopback address"},
		{[]string{"mcp", "serve", "--http", ":0"}, "refusing to listen on non-loopback address"},
		{[]string{"mcp", "serve", "--http"}, "requires an address"},
		{[]string{"mcp", "serve", "--timeout", "nope"}, "invalid --timeout"},
		{[]string{"mcp", "serve", "--timeout", "0s"}, "invalid --timeout"},
		{[]string{"mcp", "serve", "--workspace", filepath.Join(t.TempDir(), "missing")}, "workspace"},
		{[]string{"mcp", "serve", "--workspace="}, "requires a directory"},
		{[]string{"mcp", "serve", "--bogus"}, "unknown argument"},
		{[]string{"mcp", "serve", "extra"}, "unknown argument"},
		{[]string{"mcp", "serve", "--read-only=true"}, "takes no value"},
		{[]string{"mcp", "serve", "--tools"}, "requires a comma-separated list"},
		{[]string{"mcp", "serve", "--tools", " , "}, "requires at least one tool name"},
		{[]string{"mcp", "serve", "--tools", "agentsec_nope"}, "unknown MCP tool"},
		{[]string{"mcp", "serve", "--read-only", "--tools", "agentsec_run_catalog"}, "disabled by --read-only"},
		{[]string{"mcp", "serve", "--token-file"}, "requires a path"},
		{[]string{"mcp", "serve", "--http", "0.0.0.0:0", "--token-file", filepath.Join(t.TempDir(), "missing-token")}, "read token file"},
		{[]string{"mcp", "serve", "--http", "0.0.0.0:0", "--token", "a", "--token-file", "b"}, "cannot be combined"},
		{[]string{"mcp", "serve", "--audit-log"}, "requires a file path"},
		{[]string{"mcp", "serve", "--rate-limit"}, "requires a positive number"},
		{[]string{"mcp", "serve", "--rate-limit", "0"}, "invalid rate limit"},
		{[]string{"mcp", "serve", "--rate-limit", "abc"}, "invalid rate limit"},
	}
	for _, c := range cases {
		errBuf.Reset()
		if code := run(c.args, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), c.want) {
			t.Errorf("args %v: code=%d err=%q (want %q)", c.args, code, errBuf.String(), c.want)
		}
	}

	// Stdio transport end-to-end with no tools installed: initialize and
	// tools/list still work and notifications get no reply.
	work := t.TempDir()
	empty := t.TempDir()
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"agentsec_tools","arguments":{}}}`,
	}, "\n") + "\n"
	out.Reset()
	errBuf.Reset()
	code := run([]string{"--bin-dir", empty, "mcp", "serve", "--workspace", work}, strings.NewReader(input), &out, &errBuf)
	if code != 0 {
		t.Fatalf("stdio serve exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "agentsec mcp: stdio server ready") || !strings.Contains(errBuf.String(), "workspace") {
		t.Errorf("stdio startup log = %q", errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("stdout lines = %d:\n%s", len(lines), out.String())
	}
	var initResp map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatal(err)
	}
	info := initResp["result"].(map[string]any)["serverInfo"].(map[string]any)
	if info["name"] != "agentsec" || info["version"] != version.Version {
		t.Errorf("serverInfo = %v", info)
	}
	if !strings.Contains(lines[1], "agentsec_validate_preflight") {
		t.Errorf("tools/list response: %s", lines[1])
	}
	var callResp struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &callResp); err != nil || len(callResp.Result.Content) != 1 {
		t.Fatalf("tools/call response: %v\n%s", err, lines[2])
	}
	var toolsReport struct {
		Found int `json:"found"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal([]byte(callResp.Result.Content[0].Text), &toolsReport); err != nil || toolsReport.Found != 0 || toolsReport.Total != 8 {
		t.Errorf("agentsec_tools with empty bin dir = %+v (%v)", toolsReport, err)
	}

	// --read-only plus --tools restricts tools/list and reports the mode at startup.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--bin-dir", empty, "mcp", "serve", "--read-only", "--tools", "agentsec_tools,agentsec_validate_preflight", "--workspace", work}, strings.NewReader(input), &out, &errBuf)
	if code != 0 {
		t.Fatalf("restricted stdio serve exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "read-only, 2/13 tools") {
		t.Errorf("restricted startup log = %q", errBuf.String())
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 2 || listResp.Result.Tools[0].Name != "agentsec_tools" || listResp.Result.Tools[1].Name != "agentsec_validate_preflight" {
		t.Errorf("restricted tools/list = %+v", listResp.Result.Tools)
	}
}

func TestResolveMCPToken(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "token.txt")
	if err := os.WriteFile(file, []byte("  file-token-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := resolveMCPToken("", false, file, true); err != nil || tok != "file-token-123" {
		t.Errorf("token file = %q, %v", tok, err)
	}
	if _, err := resolveMCPToken("", false, empty, true); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("empty token file error = %v", err)
	}
	if _, err := resolveMCPToken("", false, filepath.Join(dir, "nope"), true); err == nil {
		t.Error("missing token file should fail")
	}
	if _, err := resolveMCPToken("flag", true, file, true); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Errorf("combined tokens error = %v", err)
	}
	if tok, err := resolveMCPToken("  flag-token ", true, "", false); err != nil || tok != "flag-token" {
		t.Errorf("flag token = %q, %v", tok, err)
	}
	t.Setenv("AGENTSEC_MCP_TOKEN", " env-token ")
	if tok, err := resolveMCPToken("", false, "", false); err != nil || tok != "env-token" {
		t.Errorf("env token = %q, %v", tok, err)
	}
	if tok, err := resolveMCPToken("", true, "", false); err != nil || tok != "" {
		t.Errorf("explicit empty token should win over env: %q, %v", tok, err)
	}
}

func TestDoctorAggregation(t *testing.T) {
	binDir := t.TempDir()
	// Create two pass tools and one failing mcpmap. aig left missing.
	for _, name := range []string{"agent-catalog", "trustgate"} {
		writeFakeTool(t, binDir, name, "doctor pass self-test ok")
	}
	writeFakeTool(t, binDir, "mcpmap", "doctor fail mcpmap test FAILED detail")
	t.Setenv("AGENTSEC_BIN_DIR", binDir)

	var out, errBuf bytes.Buffer
	code := run([]string{"doctor"}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("doctor with failing tool code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	text := out.String()
	for _, want := range []string{"passed=2 failed=1 missing=5 total=8", "status: FAILED", "mcpmap test FAILED detail", "MISSING"} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor text missing %q:\n%s", want, text)
		}
	}
	out.Reset()
	code = run([]string{"doctor", "--json"}, nil, &out, &errBuf)
	var rep struct {
		Schema  string `json:"schema"`
		OK      bool   `json:"ok"`
		Passed  int    `json:"passed"`
		Failed  int    `json:"failed"`
		Missing int    `json:"missing"`
		Tools   []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"tools"`
	}
	if code != 1 || json.Unmarshal(out.Bytes(), &rep) != nil || rep.Schema != "agentsec.doctor/v1" || rep.OK || rep.Passed != 2 || rep.Failed != 1 || rep.Missing != 5 || len(rep.Tools) != 8 {
		t.Errorf("doctor json code=%d out=%s", code, out.String())
	}

	// --require-all fails on missing tools even when all present pass.
	allPass := t.TempDir()
	for _, tool := range []string{"agent-catalog", "mcpmap", "trustgate"} {
		writeFakeTool(t, allPass, tool, "pass")
	}
	out.Reset()
	if code := run([]string{"doctor", "--bin-dir", allPass, "--require-all"}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "missing tools with --require-all") {
		t.Errorf("require-all code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"doctor", "--bin-dir", allPass}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "status: OK") {
		t.Errorf("doctor partial allowed code=%d out=%s", code, out.String())
	}
	if code := run([]string{"doctor", "extra"}, nil, &out, &errBuf); code != 1 {
		t.Errorf("doctor positional code=%d", code)
	}
	if code := run([]string{"doctor", "-h"}, nil, &out, &errBuf); code != 0 {
		t.Errorf("doctor help code=%d", code)
	}
}

func TestPassthroughAndRecipes(t *testing.T) {
	binDir := t.TempDir()
	// Fake catalog records args and handles import/stats/list.
	// Cross-platform fake tools (Go helper binaries, no shell scripts) in a
	// real on-disk directory pointed to by AGENTSEC_BIN_DIR.
	buildFakes(t, binDir)
	t.Setenv("AGENTSEC_BIN_DIR", binDir)

	var out, errBuf bytes.Buffer
	// Alias resolution and passthrough exit code.
	code := run([]string{"catalog", "list", "--text", "docs"}, nil, &out, &errBuf)
	if code != 3 || !strings.Contains(out.String(), "catalog passthrough: list --text docs") {
		t.Errorf("alias passthrough: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := run([]string{"detect", "scan", "x.json"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "detect: scan x.json") {
		t.Errorf("alias detect: code=%d out=%q", code, out.String())
	}
	// Stdin passthrough and --bin-dir global form.
	out.Reset()
	if code := run([]string{"--bin-dir", binDir, "aig", "build"}, strings.NewReader("hello"), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "aig got stdin: hello build") {
		t.Errorf("stdin passthrough: code=%d out=%q", code, out.String())
	}
	// Missing tool reports error.
	empty := t.TempDir()
	errBuf.Reset()
	if code := run([]string{"--bin-dir", empty, "mcpmap", "doctor"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "mcpmap") {
		t.Errorf("missing tool: code=%d err=%q", code, errBuf.String())
	}

	// Recipe catalog.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"run", "catalog", "catalog.json", "a.json", "b.json", "--bin-dir", binDir}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(errBuf.String(), "agentsec catalog import --catalog catalog.json a.json b.json") || !strings.Contains(out.String(), "import args: import --catalog catalog.json a.json b.json") || !strings.Contains(out.String(), "stats done") {
		t.Errorf("recipe catalog: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Recipe incident with --out-dir.
	outDir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	code = run([]string{"run", "incident", "case-dir", "--out-dir", outDir, "--bin-dir", binDir}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "verified") || !strings.Contains(errBuf.String(), "agentsec agentir analyze case-dir --fail-on none --out json --output") || !strings.Contains(errBuf.String(), "report.json") {
		t.Errorf("recipe incident: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Recipe errors and help.
	out.Reset()
	if code := run([]string{"run"}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "incident") {
		t.Errorf("run no args: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"run", "catalog", "--bin-dir", binDir}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "usage: agentsec run catalog") {
		t.Errorf("run bad args: code=%d err=%q", code, errBuf.String())
	}
	out.Reset()
	if code := run([]string{"run", "nope"}, nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "unknown recipe") {
		t.Errorf("run unknown: code=%d err=%q", code, errBuf.String())
	}
	out.Reset()
	if code := run([]string{"run", "catalog", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Recipe catalog") {
		t.Errorf("run help: code=%d out=%q", code, out.String())
	}
}

func TestToolsWithFakeBinaries(t *testing.T) {
	binDir := t.TempDir()
	buildFakes(t, binDir)
	t.Setenv("AGENTSEC_BIN_DIR", binDir)
	var out, errBuf bytes.Buffer
	if code := run([]string{"tools"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "4/8 tools available") || !strings.Contains(out.String(), "agent-catalog version") || !strings.Contains(out.String(), "bin-dir") {
		t.Errorf("tools text: code=%d out=%s", code, out.String())
	}
}

func buildFakes(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"agent-catalog", "agentir", "preflight-detect", "aig"} {
		mode := "pass"
		if name == "agent-catalog" {
			mode = "version"
		}
		writeFakeTool(t, dir, name, mode)
	}
}

func writeFakeTool(t *testing.T, dir, name, mode string) {
	t.Helper()
	// Copy a tiny Go helper binary that emulates the real binary's CLI
	// surface. This works on all OSes (no shell scripts needed). Each
	// (name, mode) pair is built once per test run and cached, which keeps the
	// suite fast instead of rebuilding the same helpers in every test.
	built := cachedFakeTool(t, name, mode)
	data, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	binName := name
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	if err := os.WriteFile(filepath.Join(dir, binName), data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func cachedFakeTool(t *testing.T, name, mode string) string {
	t.Helper()
	fakeBuildMu.Lock()
	defer fakeBuildMu.Unlock()
	key := name + "|" + mode
	if p, ok := fakeBuildCache[key]; ok {
		return p
	}
	if fakeCacheRoot == "" {
		root, err := os.MkdirTemp("", "agentsec-fake-tools-")
		if err != nil {
			t.Fatal(err)
		}
		fakeCacheRoot = root
	}
	srcDir, err := os.MkdirTemp(fakeCacheRoot, "src-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(srcDir)
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(fakeToolSource(mode)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module fake\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(fakeCacheRoot, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binName := name
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	safeKey := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, key)
	outPath := filepath.Join(binDir, safeKey+"_"+binName)
	cmd := exec.Command("go", "build", "-o", outPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake %s: %v\n%s", name, err, out)
	}
	fakeBuildCache[key] = outPath
	return outPath
}

func fakeToolSource(mode string) string {
	return `package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	args := os.Args[1:]
	joined := strings.Join(args, " ")
	mode := "` + mode + `"
	base := "fake"
	if len(os.Args) > 0 {
		base = strings.TrimSuffix(strings.ToLower(filepathBase(os.Args[0])), ".exe")
	}
	if strings.HasPrefix(mode, "doctor pass") {
		fmt.Println("self-test ok")
		return
	}
	if strings.HasPrefix(mode, "doctor fail") {
		fmt.Fprintln(os.Stderr, "mcpmap test FAILED detail")
		os.Exit(1)
	}
	if mode == "scanjson" {
		// Minimal JSON scanner reports used by ` + "`agentsec scan`" + ` CLI tests.
		switch {
		case base == "agent-preflight" && len(args) > 0 && args[0] == "check":
			fmt.Println(` + "`" + `{"files":1,"findings":[{"rule_id":"mcp/plaintext-secret","title":"Literal secret","severity":"error","message":"literal secret","suggestion":"use a reference","file":"app/.mcp.json","line":7}]}` + "`" + `)
		case base == "preflight" && len(args) > 0 && args[0] == "check":
			fmt.Println(` + "`" + `{"findings":[{"rule_id":"keycloak/bootstrap-admin","title":"Weak bootstrap","severity":"warning","message":"weak password","file":"keycloak/keycloak.env","line":7}]}` + "`" + `)
		case base == "trustgate":
			fmt.Println(` + "`" + `{"schema":"trustgate.report/v1","findings":[]}` + "`" + `)
		case base == "preflight-detect":
			fmt.Println(` + "`" + `{"schema":"preflight-detect.report/v1","files_scanned":1,"findings":[]}` + "`" + `)
		case base == "aig":
			fmt.Println(` + "`" + `{"schema":"agent-identity-graph.report/v1","findings":[]}` + "`" + `)
		default:
			fmt.Println(` + "`" + `{"findings":[]}` + "`" + `)
		}
		return
	}
	if base == "agent-catalog" {
		if mode == "version" && (len(args) == 0 || args[0] == "--version" || args[0] == "version") {
			fmt.Println("agent-catalog version (test)")
			return
		}
		if len(args) > 0 && args[0] == "doctor" {
			fmt.Println("catalog doctor ok")
			return
		}
		if len(args) > 0 && args[0] == "import" {
			fmt.Printf("import args: %s\n", joined)
			return
		}
		if len(args) > 0 && args[0] == "stats" {
			fmt.Println("stats done")
			return
		}
		fmt.Printf("catalog passthrough: %s\n", joined)
		os.Exit(3)
	}
	if base == "agentir" {
		if len(args) > 0 && args[0] == "verify" {
			fmt.Println("verified")
			return
		}
		if len(args) > 0 && args[0] == "analyze" {
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--output" {
					_ = os.WriteFile(args[i+1], []byte(joined), 0o644)
				}
			}
			fmt.Println("analyze done")
			return
		}
		return
	}
	if base == "aig" {
		data, _ := io.ReadAll(os.Stdin)
		fmt.Printf("aig got stdin: %s %s\n", strings.TrimSpace(string(data)), joined)
		return
	}
	if base == "preflight-detect" {
		fmt.Printf("detect: %s\n", joined)
		return
	}
	if mode == "pass" {
		fmt.Println("ok")
		return
	}
}

func filepathBase(p string) string {
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		return p[i+1:]
	}
	return p
}
`
}
