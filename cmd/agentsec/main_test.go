package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/version"
)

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
	// Build a tiny Go helper binary per tool that emulates the real binary's
	// CLI surface. This works on all OSes (no shell scripts needed).
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(fakeToolSource(mode)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module fake\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binName := name
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	outPath := filepath.Join(dir, binName)
	cmd := exec.Command("go", "build", "-o", outPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake %s: %v\n%s", name, err, out)
	}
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
