package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amirhosseing/agentsec/internal/toolset"
	"github.com/Amirhosseing/agentsec/internal/version"
)

type execCall struct {
	tool string
	args []string
	dir  string
}

func testServer(t *testing.T, workspace string, missing ...string) (*Server, *[]execCall) {
	t.Helper()
	s, err := New(Options{Workspace: workspace, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	miss := map[string]bool{}
	for _, m := range missing {
		miss[m] = true
	}
	s.resolveFn = func(name string) (toolset.Resolved, bool) {
		tool, ok := toolset.Lookup(name)
		if !ok {
			return toolset.Resolved{}, false
		}
		if miss[tool.Name] {
			return toolset.Resolved{Tool: tool, Found: false, ErrorMessage: tool.Binary + " not found"}, true
		}
		return toolset.Resolved{Tool: tool, Path: filepath.Join("/fake/bin", tool.Binary), Found: true, Source: "test"}, true
	}
	s.versionFn = func(ctx context.Context, res toolset.Resolved) string {
		return res.Tool.Name + " 9.9.9"
	}
	calls := &[]execCall{}
	var mu sync.Mutex
	s.execFn = func(ctx context.Context, res toolset.Resolved, args []string, dir string) (string, string, int) {
		mu.Lock()
		*calls = append(*calls, execCall{tool: res.Tool.Name, args: append([]string(nil), args...), dir: dir})
		mu.Unlock()
		return "ok from " + res.Tool.Name, "", 0
	}
	return s, calls
}

func rpc(t *testing.T, s *Server, msg string) (map[string]any, bool) {
	t.Helper()
	resp, ok := s.Handle(context.Background(), []byte(msg))
	if !ok {
		return nil, false
	}
	var out map[string]any
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, resp)
	}
	return out, true
}

func callTool(t *testing.T, s *Server, name string, args any) CallResult {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": json.RawMessage(raw)})
	resp, ok := s.Handle(context.Background(), req)
	if !ok {
		t.Fatalf("tools/call %s returned no response", name)
	}
	var out struct {
		Result CallResult `json:"result"`
		Error  *rpcError  `json:"error"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		t.Fatalf("decode tools/call: %v\n%s", err, resp)
	}
	if out.Error != nil {
		t.Fatalf("tools/call %s rpc error: %+v", name, out.Error)
	}
	if len(out.Result.Content) != 1 || out.Result.Content[0].Type != "text" {
		t.Fatalf("unexpected content: %+v", out.Result.Content)
	}
	return out.Result
}

func TestProtocolBasics(t *testing.T) {
	ws := t.TempDir()
	s, _ := testServer(t, ws)

	// initialize echoes a requested protocol version and identifies the server.
	out, ok := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	if !ok {
		t.Fatal("initialize got no response")
	}
	res := out["result"].(map[string]any)
	if res["protocolVersion"] != "2025-11-25" {
		t.Errorf("protocolVersion = %v", res["protocolVersion"])
	}
	info := res["serverInfo"].(map[string]any)
	if info["name"] != "agentsec" || info["version"] != version.Version {
		t.Errorf("serverInfo = %v", info)
	}
	if _, ok := res["capabilities"].(map[string]any)["tools"]; !ok {
		t.Errorf("tools capability missing: %v", res["capabilities"])
	}
	if !strings.Contains(res["instructions"].(string), "workspace") {
		t.Errorf("instructions = %v", res["instructions"])
	}
	// An unsupported version is answered with the newest supported one.
	out, _ = rpc(t, s, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}`)
	if got := out["result"].(map[string]any)["protocolVersion"]; got != supportedProtocolVersions[0] {
		t.Errorf("unsupported version answered with %v", got)
	}
	// Default protocol version when the client sends none.
	out, _ = rpc(t, s, `{"jsonrpc":"2.0","id":"abc","method":"initialize","params":{}}`)
	if out["result"].(map[string]any)["protocolVersion"] != ProtocolVersion {
		t.Errorf("default protocolVersion = %v", out["result"].(map[string]any)["protocolVersion"])
	}

	// Notifications get no response.
	for _, note := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/unknown"}`,
	} {
		if _, ok := rpc(t, s, note); ok {
			t.Errorf("notification %s produced a response", note)
		}
	}

	if out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":2,"method":"ping"}`); out["result"] == nil {
		t.Errorf("ping result = %v", out)
	}
	if out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":3,"method":"bogus/method"}`); out["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Errorf("unknown method = %v", out)
	}
	if out, _ := rpc(t, s, `not json`); out["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Errorf("parse error = %v", out)
	}
	if out, _ := rpc(t, s, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); out["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Errorf("batch = %v", out)
	}
	if out, _ := rpc(t, s, `{"jsonrpc":"1.0","id":1,"method":"ping"}`); out["error"].(map[string]any)["code"].(float64) != -32600 {
		t.Errorf("bad version = %v", out)
	}
	if out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope","arguments":{}}}`); out["error"].(map[string]any)["code"].(float64) != -32602 {
		t.Errorf("unknown tool = %v", out)
	}
	if out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}}`); out["error"].(map[string]any)["code"].(float64) != -32602 {
		t.Errorf("missing tool name = %v", out)
	}
	// A notification for tools/call is executed silently without a response.
	if _, ok := rpc(t, s, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"agentsec_tools","arguments":{}}}`); ok {
		t.Error("notification tools/call produced a response")
	}
}

func TestToolsListSchema(t *testing.T) {
	s, _ := testServer(t, t.TempDir())
	out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(toolNames) {
		t.Fatalf("tools = %d, want %d", len(tools), len(toolNames))
	}
	seen := map[string]bool{}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		name := tool["name"].(string)
		seen[name] = true
		if tool["description"].(string) == "" {
			t.Errorf("%s has no description", name)
		}
		schema := tool["inputSchema"].(map[string]any)
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s schema = %v", name, schema)
		}
	}
	for _, name := range toolNames {
		if !seen[name] {
			t.Errorf("tool %s missing from tools/list", name)
		}
	}
}

func TestToolListAndDoctor(t *testing.T) {
	ws := t.TempDir()
	s, _ := testServer(t, ws, "aig")
	root := s.Workspace()
	res := callTool(t, s, "agentsec_tools", map[string]any{})
	if res.IsError {
		t.Fatalf("agentsec_tools error: %s", res.Content[0].Text)
	}
	var report struct {
		Schema string `json:"schema"`
		Found  int    `json:"found"`
		Total  int    `json:"total"`
		Tools  []struct {
			Name    string `json:"name"`
			Found   bool   `json:"found"`
			Version string `json:"version"`
			Binary  string `json:"binary"`
		} `json:"tools"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &report); err != nil {
		t.Fatalf("tools JSON: %v", err)
	}
	if report.Schema != "agentsec.tools/v1" || report.Found != 7 || report.Total != 8 || len(report.Tools) != 8 {
		t.Errorf("tools report = %+v", report)
	}
	for _, row := range report.Tools {
		if row.Name == "aig" {
			if row.Found || row.Version != "" {
				t.Errorf("aig should be missing: %+v", row)
			}
		} else if !row.Found || row.Version == "" {
			t.Errorf("row %s = %+v", row.Name, row)
		}
	}

	// Doctor: all found tools pass; require_all fails only because aig is missing.
	var calls []execCall
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		calls = append(calls, execCall{tool: r.Tool.Name, args: append([]string(nil), args...), dir: dir})
		return "self-test ok for " + r.Tool.Name, "", 0
	}
	doc := callTool(t, s, "agentsec_doctor", map[string]any{})
	var dr struct {
		Schema  string `json:"schema"`
		OK      bool   `json:"ok"`
		Passed  int    `json:"passed"`
		Failed  int    `json:"failed"`
		Missing int    `json:"missing"`
		Total   int    `json:"total"`
	}
	if err := json.Unmarshal([]byte(doc.Content[0].Text), &dr); err != nil {
		t.Fatal(err)
	}
	if dr.Schema != "agentsec.doctor/v1" || !dr.OK || dr.Passed != 7 || dr.Failed != 0 || dr.Missing != 1 || dr.Total != 8 {
		t.Errorf("doctor (no require_all) = %+v", dr)
	}
	for _, c := range calls {
		if c.dir != root {
			t.Errorf("doctor ran in %q, want workspace %q", c.dir, root)
		}
	}
	doc = callTool(t, s, "agentsec_doctor", map[string]any{"require_all": true})
	if err := json.Unmarshal([]byte(doc.Content[0].Text), &dr); err != nil {
		t.Fatal(err)
	}
	if dr.OK || dr.Missing != 1 {
		t.Errorf("doctor (require_all) = %+v", dr)
	}
	// A failing tool is reported with a tail of its output.
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		if r.Tool.Name == "mcpmap" {
			return "", "line1\nline2 FAILED detail\n", 1
		}
		return "ok", "", 0
	}
	doc = callTool(t, s, "agentsec_doctor", map[string]any{})
	var raw map[string]any
	_ = json.Unmarshal([]byte(doc.Content[0].Text), &raw)
	if raw["ok"] != false || raw["failed"].(float64) != 1 || raw["passed"].(float64) != 6 {
		t.Errorf("doctor with failure = %v", raw)
	}
	if !strings.Contains(doc.Content[0].Text, "line2 FAILED detail") {
		t.Errorf("failing tail missing: %s", doc.Content[0].Text)
	}
	if res := callTool(t, s, "agentsec_doctor", map[string]any{"bogus": 1}); !res.IsError {
		t.Error("unknown doctor argument should be an error")
	}
}

func TestValidatePreflightRecipe(t *testing.T) {
	ws := t.TempDir()
	mustMkdir(t, filepath.Join(ws, "clean"))
	mustWrite(t, filepath.Join(ws, "clean", ".mcp.json"), `{"mcpServers":{}}`)
	mustWrite(t, filepath.Join(ws, "catalog.json"), `{}`)
	s, calls := testServer(t, ws)
	root := s.Workspace()
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		*calls = append(*calls, execCall{tool: r.Tool.Name, args: append([]string(nil), args...), dir: dir})
		switch r.Tool.Name {
		case "agent-preflight":
			return "agent-preflight: clean\nNo findings.\n", "", 0
		case "catalog":
			return "Catalog: catalog.json\nAgents: 6\n", "", 0
		}
		return "", "", 0
	}

	res := callTool(t, s, "agentsec_validate_preflight", map[string]any{"path": "clean"})
	if res.IsError {
		t.Fatalf("validate_preflight error: %s", res.Content[0].Text)
	}
	text := res.Content[0].Text
	for _, want := range []string{"[1/1] agentsec agent-preflight check -path", "No findings.", "[agentsec exit code: 0]"} {
		if !strings.Contains(text, want) {
			t.Errorf("validate output missing %q:\n%s", want, text)
		}
	}
	if len(*calls) != 1 || (*calls)[0].tool != "agent-preflight" {
		t.Fatalf("calls = %+v", *calls)
	}
	if (*calls)[0].dir != root || (*calls)[0].args[0] != "check" || (*calls)[0].args[1] != "-path" || (*calls)[0].args[2] != filepath.Join(root, "clean") {
		t.Errorf("agent-preflight call = %+v", (*calls)[0])
	}

	// With a catalog: both steps run and catalog stats are included.
	*calls = nil
	res = callTool(t, s, "agentsec_validate_preflight", map[string]any{"path": "clean", "catalog": "catalog.json"})
	if res.IsError || !strings.Contains(res.Content[0].Text, "Agents: 6") || !strings.Contains(res.Content[0].Text, "[2/2]") {
		t.Errorf("validate with catalog = %s", res.Content[0].Text)
	}
	if len(*calls) != 2 || (*calls)[1].args[0] != "stats" || (*calls)[1].args[1] != "--catalog" || (*calls)[1].args[2] != filepath.Join(root, "catalog.json") {
		t.Errorf("catalog call = %+v", *calls)
	}

	// Findings (exit 1) are a successful tool result, not a tool error.
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		return "ERROR mcp/plaintext-secret\n4 finding(s)\n", "", 1
	}
	res = callTool(t, s, "agentsec_validate_preflight", map[string]any{"path": "clean"})
	if res.IsError || !strings.Contains(res.Content[0].Text, "[agentsec exit code: 1]") || !strings.Contains(res.Content[0].Text, "mcp/plaintext-secret") {
		t.Errorf("findings result = isError %v text %s", res.IsError, res.Content[0].Text)
	}

	// Missing required tool is a tool error.
	for _, missing := range []string{"agent-preflight"} {
		s2, _ := testServer(t, ws, missing)
		res = callTool(t, s2, "agentsec_validate_preflight", map[string]any{"path": "clean"})
		if !res.IsError || !strings.Contains(res.Content[0].Text, "required tool not installed: agent-preflight") {
			t.Errorf("missing tool result = %+v", res)
		}
	}

	// Workspace escapes and invalid arguments are rejected before any tool runs.
	for _, bad := range []map[string]any{
		{},
		{"path": ""},
		{"path": "../outside"},
		{"path": "clean/../../outside"},
		{"path": "/etc/passwd"},
		{"path": `C:\Windows\win.ini`},
		{"path": "does-not-exist"},
		{"path": "clean", "catalog": "../catalog.json"},
		{"path": "clean", "unknown": true},
		{"path": 123},
	} {
		res = callTool(t, s, "agentsec_validate_preflight", bad)
		if !res.IsError {
			t.Errorf("args %v should be rejected, got: %s", bad, res.Content[0].Text)
		}
	}
	// The workspace root itself is allowed for path checks.
	res = callTool(t, s, "agentsec_validate_preflight", map[string]any{"path": "."})
	if res.IsError {
		t.Errorf("root path rejected: %s", res.Content[0].Text)
	}
}

func TestCatalogAndIncidentRecipes(t *testing.T) {
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, "artifact.json"), `{"schema":"mcpmap.inventory/v1"}`)
	mustMkdir(t, filepath.Join(ws, "case-demo"))
	s, calls := testServer(t, ws)
	root := s.Workspace()
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		*calls = append(*calls, execCall{tool: r.Tool.Name, args: append([]string(nil), args...), dir: dir})
		if len(args) > 0 && args[0] == "import" {
			return "artifact.json: kind=mcpmap agents +1/~0\n", "", 0
		}
		if len(args) > 0 && args[0] == "stats" {
			return "Catalog: catalog.json\nAgents: 6\n", "", 0
		}
		if len(args) > 0 && args[0] == "verify" {
			return "OK: 10/10 artifacts verified\n", "", 0
		}
		if len(args) > 0 && args[0] == "analyze" {
			return "agentir: 48 event(s), 26 finding(s)\n", "", 0
		}
		return "ok", "", 0
	}

	res := callTool(t, s, "agentsec_run_catalog", map[string]any{"catalog": "catalog.json", "artifacts": []string{"artifact.json"}})
	if res.IsError {
		t.Fatalf("run_catalog error: %s", res.Content[0].Text)
	}
	for _, want := range []string{"[1/2] agentsec catalog import --catalog", "artifact.json: kind=mcpmap", "[2/2] agentsec catalog stats --catalog", "Agents: 6", "[agentsec exit code: 0]"} {
		if !strings.Contains(res.Content[0].Text, want) {
			t.Errorf("catalog output missing %q:\n%s", want, res.Content[0].Text)
		}
	}
	if len(*calls) != 2 || (*calls)[0].args[0] != "import" || (*calls)[0].args[1] != "--catalog" || (*calls)[0].args[2] != filepath.Join(root, "catalog.json") || (*calls)[0].args[3] != filepath.Join(root, "artifact.json") {
		t.Errorf("catalog calls = %+v", *calls)
	}
	if (*calls)[0].dir != root {
		t.Errorf("cwd = %q", (*calls)[0].dir)
	}

	// Bad catalog paths and artifacts.
	for _, args := range []map[string]any{
		{"catalog": "catalog.json", "artifacts": []string{}},
		{"catalog": "catalog.json"},
		{"catalog": "../catalog.json", "artifacts": []string{"artifact.json"}},
		{"catalog": "no-such-dir/catalog.json", "artifacts": []string{"artifact.json"}},
		{"catalog": ".", "artifacts": []string{"artifact.json"}},
		{"catalog": "catalog.json", "artifacts": []string{"../artifact.json"}},
		{"catalog": "catalog.json", "artifacts": []string{"missing.json"}},
	} {
		if res := callTool(t, s, "agentsec_run_catalog", args); !res.IsError {
			t.Errorf("run_catalog %v should fail: %s", args, res.Content[0].Text)
		}
	}
	// A failing import is a tool error.
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		return "", "import failed: bad artifact\n", 1
	}
	res = callTool(t, s, "agentsec_run_catalog", map[string]any{"catalog": "catalog.json", "artifacts": []string{"artifact.json"}})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "[agentsec exit code: 1]") {
		t.Errorf("failed import result = isError %v %s", res.IsError, res.Content[0].Text)
	}

	// Incident recipe writes into a nested new out_dir inside the workspace.
	*calls = nil
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		*calls = append(*calls, execCall{tool: r.Tool.Name, args: append([]string(nil), args...), dir: dir})
		if len(args) > 0 && args[0] == "verify" {
			return "OK: 10/10 artifacts verified\n", "", 0
		}
		return "agentir: 48 event(s), 26 finding(s)\n", "", 0
	}
	res = callTool(t, s, "agentsec_run_incident", map[string]any{"case": "case-demo", "out_dir": "out/incident"})
	if res.IsError {
		t.Fatalf("run_incident error: %s", res.Content[0].Text)
	}
	outAbs := filepath.Join(root, "out", "incident")
	if info, err := os.Stat(outAbs); err != nil || !info.IsDir() {
		t.Errorf("out_dir was not created: %v", err)
	}
	for _, want := range []string{"[1/4] agentsec agentir verify", "[4/4] agentsec agentir analyze", "findings.ocsf.json", "[agentsec exit code: 0]"} {
		if !strings.Contains(res.Content[0].Text, want) {
			t.Errorf("incident output missing %q:\n%s", want, res.Content[0].Text)
		}
	}
	if len(*calls) != 4 || (*calls)[1].args[6] != "--output" || filepath.Clean((*calls)[1].args[7]) != filepath.Join(outAbs, "report.json") {
		t.Errorf("incident calls = %+v", *calls)
	}
	// Incident rejections.
	for _, args := range []map[string]any{
		{"case": "missing-case", "out_dir": "out2"},
		{"case": "artifact.json", "out_dir": "out2"},
		{"case": "case-demo", "out_dir": "../escape"},
		{"case": "case-demo", "out_dir": "."},
		{"case": "../case", "out_dir": "out2"},
		{},
	} {
		if res := callTool(t, s, "agentsec_run_incident", args); !res.IsError {
			t.Errorf("run_incident %v should fail: %s", args, res.Content[0].Text)
		}
	}
	s2, _ := testServer(t, ws, "agentir")
	if res := callTool(t, s2, "agentsec_run_incident", map[string]any{"case": "case-demo", "out_dir": "out3"}); !res.IsError || !strings.Contains(res.Content[0].Text, "required tool not installed: agentir") {
		t.Errorf("missing agentir = %+v", res)
	}
}

func TestSymlinkEscapeRejected(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret.json"), `{}`)
	if err := os.Symlink(outside, filepath.Join(ws, "linkdir")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.json"), filepath.Join(ws, "linkfile.json")); err != nil {
		t.Skipf("file symlinks not available: %v", err)
	}
	s, _ := testServer(t, ws)
	if res := callTool(t, s, "agentsec_validate_preflight", map[string]any{"path": "linkdir"}); !res.IsError || !strings.Contains(res.Content[0].Text, "outside the workspace") {
		t.Errorf("symlink dir escape = %+v", res)
	}
	if res := callTool(t, s, "agentsec_validate_preflight", map[string]any{"path": "linkfile.json"}); !res.IsError || !strings.Contains(res.Content[0].Text, "outside the workspace") {
		t.Errorf("symlink file escape = %+v", res)
	}
	if res := callTool(t, s, "agentsec_run_catalog", map[string]any{"catalog": "linkdir/catalog.json", "artifacts": []string{"linkfile.json"}}); !res.IsError {
		t.Errorf("symlink parent escape = %+v", res)
	}
	mustWrite(t, filepath.Join(ws, "artifact.json"), `{}`)
	if res := callTool(t, s, "agentsec_run_catalog", map[string]any{"catalog": "linkfile.json", "artifacts": []string{"artifact.json"}}); !res.IsError || !strings.Contains(res.Content[0].Text, "outside the workspace") {
		t.Errorf("symlink output escape = %+v", res)
	}
}

func TestHTTPTransport(t *testing.T) {
	s, _ := testServer(t, t.TempDir())
	ts := httptest.NewServer(s.HTTPHandler("secret-token"))
	defer ts.Close()
	client := ts.Client()

	post := func(body, token, origin, contentType string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`

	if resp, _ := post(initBody, "", "", "application/json"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", resp.StatusCode)
	}
	if resp, _ := post(initBody, "wrong", "", "application/json"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token = %d, want 401", resp.StatusCode)
	}
	if resp, _ := post(initBody, "secret-token", "https://evil.example", "application/json"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("evil origin = %d, want 403", resp.StatusCode)
	}
	if resp, _ := post(initBody, "secret-token", "", "text/plain"); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("wrong content type = %d, want 415", resp.StatusCode)
	}
	resp, body := post(initBody, "secret-token", "http://localhost:3000", "application/json; charset=utf-8")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("initialize = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(body, `"serverInfo":{"name":"agentsec"`) {
		t.Errorf("initialize body = %s", body)
	}
	if resp, body := post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, "secret-token", "", "application/json"); resp.StatusCode != http.StatusAccepted || body != "" {
		t.Errorf("notification = %d body %q", resp.StatusCode, body)
	}
	resp, body = post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "secret-token", "", "application/json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "agentsec_validate_preflight") {
		t.Errorf("tools/list = %d %s", resp.StatusCode, body)
	}
	resp, body = post(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"agentsec_tools","arguments":{}}}`, "secret-token", "", "application/json")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "agentsec.tools/v1") {
		t.Errorf("tools/call = %d %s", resp.StatusCode, body)
	}
	if resp, _ := post(`{"jsonrpc":"2.0","id":4,"method":"ping"}`, "secret-token", "", "application/json"); resp.StatusCode != http.StatusOK {
		t.Errorf("ping = %d", resp.StatusCode)
	}
	// Oversized body -> 413.
	big := `{"jsonrpc":"2.0","id":5,"method":"ping","params":{"x":"` + strings.Repeat("a", maxBodyBytes+10) + `"}}`
	if resp, _ := post(big, "secret-token", "", "application/json"); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized = %d, want 413", resp.StatusCode)
	}
	// GET is not an SSE endpoint here.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST, DELETE" {
		t.Errorf("GET = %d allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	// DELETE ends the stateless session.
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE = %d", resp.StatusCode)
	}
	// Unknown path -> 404 (with auth).
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/other", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path = %d", resp.StatusCode)
	}

	// Without a token (loopback mode) requests work without Authorization.
	ts2 := httptest.NewServer(s.HTTPHandler(""))
	defer ts2.Close()
	req, _ = http.NewRequest(http.MethodPost, ts2.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = ts2.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("no-token handler = %d", resp.StatusCode)
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8765", "localhost:8765", "[::1]:8765", "127.0.0.2:1"} {
		if !IsLoopbackListen(addr) {
			t.Errorf("IsLoopbackListen(%q) = false", addr)
		}
	}
	for _, addr := range []string{":8765", "0.0.0.0:8765", "[::]:8765", "192.168.1.5:8765", "example.com:8765", "bad"} {
		if IsLoopbackListen(addr) {
			t.Errorf("IsLoopbackListen(%q) = true", addr)
		}
	}
}

func TestServeStdioAndHTTPContext(t *testing.T) {
	s, _ := testServer(t, t.TempDir())
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		``,
		`not json`,
	}, "\n")
	var out bytes.Buffer
	if err := s.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("stdio lines = %d:\n%s", len(lines), out.String())
	}
	for i, line := range lines {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Errorf("line %d invalid JSON: %v", i, err)
		}
		if v["jsonrpc"] != "2.0" {
			t.Errorf("line %d = %v", i, v)
		}
	}

	// ServeHTTP serves requests and shuts down cleanly when its context is cancelled.
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- s.ServeHTTP(ctx, "127.0.0.1:0", "", func(a net.Addr) { ready <- a })
	}()
	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("ServeHTTP exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("ServeHTTP did not become ready")
	}
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr.String()+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("ping over ServeHTTP = %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("ServeHTTP returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeHTTP did not shut down")
	}
}

func TestToolMetadataAndStructuredContent(t *testing.T) {
	s, _ := testServer(t, t.TempDir())
	out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(toolNames) {
		t.Fatalf("tools = %d, want %d", len(tools), len(toolNames))
	}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		name := tool["name"].(string)
		if tool["title"].(string) == "" {
			t.Errorf("%s has no title", name)
		}
		ann := tool["annotations"].(map[string]any)
		if ann["readOnlyHint"] != readOnlyTools[name] {
			t.Errorf("%s readOnlyHint = %v, want %v", name, ann["readOnlyHint"], readOnlyTools[name])
		}
		if ann["destructiveHint"] != false || ann["openWorldHint"] != false || ann["idempotentHint"] != true {
			t.Errorf("%s annotations = %v", name, ann)
		}
		if ann["title"].(string) == "" {
			t.Errorf("%s annotation title empty", name)
		}
		oschema := tool["outputSchema"].(map[string]any)
		if oschema["type"] != "object" {
			t.Errorf("%s outputSchema = %v", name, oschema)
		}
		req := oschema["required"].([]any)
		if len(req) != 4 {
			t.Errorf("%s outputSchema required = %v", name, req)
		}
		props := oschema["properties"].(map[string]any)
		for _, k := range []string{"tool", "exit_code", "is_error", "output", "report"} {
			if _, ok := props[k]; !ok {
				t.Errorf("%s outputSchema missing property %s", name, k)
			}
		}
	}

	res := callTool(t, s, "agentsec_tools", map[string]any{})
	sc := res.StructuredContent.(map[string]any)
	if sc["tool"] != "agentsec_tools" || sc["exit_code"].(float64) != 0 || sc["is_error"] != false {
		t.Errorf("structuredContent = %v", sc)
	}
	if sc["output"].(string) != res.Content[0].Text {
		t.Errorf("structuredContent.output does not match content text")
	}
	report := sc["report"].(map[string]any)
	if report["schema"] != "agentsec.tools/v1" || report["total"].(float64) != 8 {
		t.Errorf("report = %v", report)
	}

	// Doctor report includes report and exit code 1 on failure (without isError).
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		if r.Tool.Name == "mcpmap" {
			return "", "failed", 1
		}
		return "ok", "", 0
	}
	res = callTool(t, s, "agentsec_doctor", map[string]any{})
	sc = res.StructuredContent.(map[string]any)
	if res.IsError || sc["exit_code"].(float64) != 1 || sc["is_error"] != false || sc["report"].(map[string]any)["ok"] != false {
		t.Errorf("doctor structuredContent = %v (isError=%v)", sc, res.IsError)
	}

	// Validation errors produce isError=true with the tool name and exit code 1.
	res = callTool(t, s, "agentsec_validate_preflight", map[string]any{"path": "../escape"})
	sc = res.StructuredContent.(map[string]any)
	if !res.IsError || sc["tool"] != "agentsec_validate_preflight" || sc["exit_code"].(float64) != 1 || sc["is_error"] != true || sc["report"] != nil {
		t.Errorf("error structuredContent = %v (isError=%v)", sc, res.IsError)
	}
	if !strings.HasPrefix(res.Content[0].Text, "error: ") || sc["output"].(string) != res.Content[0].Text {
		t.Errorf("error text = %q / %q", res.Content[0].Text, sc["output"])
	}
}

func TestToolFilters(t *testing.T) {
	ws := t.TempDir()
	list := func(s *Server) []string {
		out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		var names []string
		for _, raw := range out["result"].(map[string]any)["tools"].([]any) {
			names = append(names, raw.(map[string]any)["name"].(string))
		}
		return names
	}

	ro, err := New(Options{Workspace: ws, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	names := list(ro)
	if len(names) != 11 {
		t.Fatalf("read-only tools = %v", names)
	}
	for _, n := range names {
		if n == "agentsec_run_catalog" || n == "agentsec_run_incident" {
			t.Errorf("write tool %s exposed in read-only mode", n)
		}
		if !readOnlyTools[n] {
			t.Errorf("non-read-only tool %s exposed", n)
		}
	}
	out, _ := rpc(t, ro, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"agentsec_run_catalog","arguments":{"catalog":"c.json","artifacts":["a.json"]}}}`)
	rpcErr := out["error"].(map[string]any)
	if rpcErr["code"].(float64) != -32602 || !strings.Contains(rpcErr["message"].(string), "tool not enabled") {
		t.Errorf("disabled tool call = %v", out)
	}
	out, _ = rpc(t, ro, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"agentsec_trustgate_scan","arguments":{"path":"."}}}`)
	if _, isErr := out["error"]; isErr {
		// It is enabled, so it may return a tool result (or not found) but not a disabled error.
		if strings.Contains(out["error"].(map[string]any)["message"].(string), "tool not enabled") {
			t.Errorf("read-only scan tool should be enabled: %v", out)
		}
	}

	sub, err := New(Options{Workspace: ws, Tools: []string{"agentsec_tools", " agentsec_aig_analyze ", "agentsec_tools"}})
	if err != nil {
		t.Fatal(err)
	}
	names = list(sub)
	if len(names) != 2 || names[0] != "agentsec_tools" || names[1] != "agentsec_aig_analyze" {
		t.Errorf("--tools subset = %v", names)
	}
	out, _ = rpc(t, sub, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"agentsec_doctor","arguments":{}}}`)
	if out["error"].(map[string]any)["message"] != "tool not enabled: agentsec_doctor" {
		t.Errorf("subset disabled call = %v", out)
	}

	both, err := New(Options{Workspace: ws, ReadOnly: true, Tools: []string{"agentsec_trustgate_scan", "agentsec_run_catalog"}})
	if err == nil {
		t.Errorf("expected error for write tool under --read-only, got names %v", list(both))
	}
	if _, err := New(Options{Workspace: ws, Tools: []string{"agentsec_nope"}}); err == nil || !strings.Contains(err.Error(), "unknown MCP tool") {
		t.Errorf("unknown tool error = %v", err)
	}
	if _, err := New(Options{Workspace: ws, Tools: []string{"  "}}); err == nil {
		t.Error("empty --tools should fail")
	}
}

func TestNewReadOnlyScanTools(t *testing.T) {
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, "context.json"), `{"schema":"trustgate.context/v1"}`)
	mustWrite(t, filepath.Join(ws, "traces.jsonl"), `{"event":"x"}`+"\n")
	mustWrite(t, filepath.Join(ws, "scope.yaml"), "schema: mcpmap.scope/v1\n")
	mustWrite(t, filepath.Join(ws, "passive.json"), `{}`)
	mustWrite(t, filepath.Join(ws, "snapshot.json"), `{"schema":"agent-identity-graph/v1"}`)
	s, calls := testServer(t, ws)
	root := s.Workspace()

	// Point the tools at a fake bundle so share/preflight-detect/rules exists.
	bundleDir := t.TempDir()
	mustMkdir(t, filepath.Join(bundleDir, "share", "preflight-detect", "rules"))
	for _, b := range []string{"trustgate", "preflight-detect", "mcpmap", "aig"} {
		mustWrite(t, filepath.Join(bundleDir, b), "fake")
	}
	baseResolve := s.resolveFn
	s.resolveFn = func(name string) (toolset.Resolved, bool) {
		r, ok := baseResolve(name)
		if ok && r.Found {
			r.Path = filepath.Join(bundleDir, r.Tool.Binary)
		}
		return r, ok
	}

	var code int
	var stdout, stderr string
	s.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		*calls = append(*calls, execCall{tool: r.Tool.Name, args: append([]string(nil), args...), dir: dir})
		return stdout, stderr, code
	}
	call := func(tool string, args map[string]any) CallResult {
		*calls = nil
		return callTool(t, s, tool, args)
	}

	// --- trustgate ---
	stdout, stderr, code = `{"schema":"trustgate.report/v1","findings":[{"id":"TG-003"}]}`, "", 2
	res := call("agentsec_trustgate_scan", map[string]any{
		"path": ".", "repo": "acme/payments", "context": "context.json", "fail_on": "critical", "format": "json",
	})
	if res.IsError {
		t.Fatalf("trustgate scan error: %s", res.Content[0].Text)
	}
	wantArgs := []string{"scan", "--out", "json", "--fail-on", "critical", "--repo", "acme/payments", "--context", filepath.Join(root, "context.json"), root}
	if len(*calls) != 1 || (*calls)[0].tool != "trustgate" || !equalArgs((*calls)[0].args, wantArgs) {
		t.Errorf("trustgate args = %+v, want %v", *calls, wantArgs)
	}
	sc := res.StructuredContent.(map[string]any)
	if sc["exit_code"].(float64) != 2 || sc["is_error"] != false || sc["report"].(map[string]any)["schema"] != "trustgate.report/v1" {
		t.Errorf("trustgate structuredContent = %v", sc)
	}
	if strings.TrimSpace(res.Content[0].Text) != stdout {
		t.Errorf("json content should be the parsed JSON document, got %q", res.Content[0].Text)
	}
	// Text format has no report and ends with the exit-code line.
	stdout, stderr, code = "TrustGate text report\n", "", 2
	res = call("agentsec_trustgate_scan", map[string]any{"path": "context.json", "format": "text", "fail_on": "none"})
	sc = res.StructuredContent.(map[string]any)
	if res.IsError || sc["report"] != nil || !strings.HasSuffix(res.Content[0].Text, "[agentsec exit code: 2]") || !strings.Contains(res.Content[0].Text, "TrustGate text report") {
		t.Errorf("trustgate text = %v / %s", res.IsError, res.Content[0].Text)
	}
	if got := (*calls)[0].args; !equalArgs(got, []string{"scan", "--out", "text", "--fail-on", "none", filepath.Join(root, "context.json")}) {
		t.Errorf("trustgate text args = %v", got)
	}
	// Exit 1 (runtime error) is an MCP tool error.
	stdout, stderr, code = "", "boom", 1
	if res = call("agentsec_trustgate_scan", map[string]any{"path": "."}); !res.IsError || res.StructuredContent.(map[string]any)["exit_code"].(float64) != 1 {
		t.Errorf("trustgate exit 1 = isError %v %v", res.IsError, res.StructuredContent)
	}
	for _, bad := range []map[string]any{
		{"path": "missing"}, {"path": "../x"},
		{"path": ".", "repo": "not-a-repo"}, {"path": ".", "fail_on": "severe"},
		{"path": ".", "format": "html"}, {"path": ".", "context": "../context.json"},
		{"path": ".", "unknown": 1}, {},
	} {
		if r := call("agentsec_trustgate_scan", bad); !r.IsError {
			t.Errorf("trustgate args %v should fail: %s", bad, r.Content[0].Text)
		}
	}

	// --- preflight-detect ---
	stdout, stderr, code = `{"schema":"preflight-detect.report/v1","findings":[{"rule_id":"PD-008"}]}`, "", 2
	res = call("agentsec_preflight_detect_scan", map[string]any{"path": "traces.jsonl", "format": "otlp", "fail_on": "medium"})
	if res.IsError {
		t.Fatalf("detect scan error: %s", res.Content[0].Text)
	}
	wantArgs = []string{"scan", "--format", "otlp", "--fail-on", "medium", "--out", "json", "--rules", filepath.Join(bundleDir, "share", "preflight-detect", "rules"), filepath.Join(root, "traces.jsonl")}
	if len(*calls) != 1 || (*calls)[0].tool != "preflight-detect" || !equalArgs((*calls)[0].args, wantArgs) {
		t.Errorf("detect args = %+v, want %v", *calls, wantArgs)
	}
	if res.StructuredContent.(map[string]any)["report"].(map[string]any)["schema"] != "preflight-detect.report/v1" {
		t.Errorf("detect structuredContent = %v", res.StructuredContent)
	}
	for _, bad := range []map[string]any{
		{"path": "missing.jsonl"}, {"path": "traces.jsonl", "format": "syslog"},
		{"path": "traces.jsonl", "fail_on": "severe"}, {"path": "traces.jsonl", "output_format": "html"}, {},
	} {
		if r := call("agentsec_preflight_detect_scan", bad); !r.IsError {
			t.Errorf("detect args %v should fail: %s", bad, r.Content[0].Text)
		}
	}

	// --- mcpmap plan ---
	stdout, stderr, code = `{"schema":"mcpmap.plan/v1","requests":0,"candidates":10}`, "", 0
	res = call("agentsec_mcpmap_plan", map[string]any{"scope": "scope.yaml", "passive_fixture": "passive.json"})
	if res.IsError {
		t.Fatalf("mcpmap plan error: %s", res.Content[0].Text)
	}
	wantArgs = []string{"plan", "--scope", filepath.Join(root, "scope.yaml"), "--out", "json", "--passive-fixture", filepath.Join(root, "passive.json")}
	if len(*calls) != 1 || (*calls)[0].tool != "mcpmap" || !equalArgs((*calls)[0].args, wantArgs) {
		t.Errorf("mcpmap args = %+v, want %v", *calls, wantArgs)
	}
	if res.StructuredContent.(map[string]any)["report"].(map[string]any)["requests"].(float64) != 0 {
		t.Errorf("mcpmap structuredContent = %v", res.StructuredContent)
	}
	for _, bad := range []map[string]any{
		{"scope": "missing.yaml"}, {"scope": "../scope.yaml"}, {"scope": "scope.yaml", "passive_fixture": "missing.json"},
		{"scope": "scope.yaml", "format": "html"}, {"scope": "scope.yaml", "unknown": true}, {},
	} {
		if r := call("agentsec_mcpmap_plan", bad); !r.IsError {
			t.Errorf("mcpmap args %v should fail: %s", bad, r.Content[0].Text)
		}
	}

	// --- aig analyze ---
	stdout, stderr, code = `{"schema":"agent-identity-graph.report/v1","findings":[{"id":"AIG-001"}]}`, "", 2
	res = call("agentsec_aig_analyze", map[string]any{"snapshot": "snapshot.json", "query": "AIG-001", "fail_on": "high"})
	if res.IsError {
		t.Fatalf("aig analyze error: %s", res.Content[0].Text)
	}
	wantArgs = []string{"analyze", "--out", "json", "--fail-on", "high", "--query", "AIG-001", filepath.Join(root, "snapshot.json")}
	if len(*calls) != 1 || (*calls)[0].tool != "aig" || !equalArgs((*calls)[0].args, wantArgs) {
		t.Errorf("aig args = %+v, want %v", *calls, wantArgs)
	}
	sc = res.StructuredContent.(map[string]any)
	if sc["exit_code"].(float64) != 2 || sc["is_error"] != false || sc["report"].(map[string]any)["schema"] != "agent-identity-graph.report/v1" {
		t.Errorf("aig structuredContent = %v", sc)
	}
	for _, bad := range []map[string]any{
		{"snapshot": "missing.json"}, {"snapshot": "../snapshot.json"},
		{"snapshot": "snapshot.json", "query": "--fail-on"}, {"snapshot": "snapshot.json", "fail_on": "severe"},
		{"snapshot": "snapshot.json", "format": "html"}, {"snapshot": "snapshot.json", "unknown": 1}, {},
	} {
		if r := call("agentsec_aig_analyze", bad); !r.IsError {
			t.Errorf("aig args %v should fail: %s", bad, r.Content[0].Text)
		}
	}

	// --- preflight check (self-hosted stack configs) ---
	mustWrite(t, filepath.Join(ws, "stack", "keycloak.env"), "KC_DB=postgres\n")
	stdout, stderr, code = `{"schema":"preflight.report/v1","findings":[{"rule_id":"keycloak/bootstrap-admin"}]}`, "", 0
	res = call("agentsec_preflight_check", map[string]any{"path": "stack", "adapter": "keycloak"})
	if res.IsError {
		t.Fatalf("preflight check error: %s", res.Content[0].Text)
	}
	wantArgs = []string{"check", "-path", filepath.Join(root, "stack"), "-format", "json", "-fail-on", "none", "-adapter", "keycloak"}
	if len(*calls) != 1 || (*calls)[0].tool != "preflight" || !equalArgs((*calls)[0].args, wantArgs) {
		t.Errorf("preflight args = %+v, want %v", *calls, wantArgs)
	}
	if res.StructuredContent.(map[string]any)["report"].(map[string]any)["schema"] != "preflight.report/v1" {
		t.Errorf("preflight structuredContent = %v", res.StructuredContent)
	}
	stdout, stderr, code = "preflight text report\n", "", 0
	res = call("agentsec_preflight_check", map[string]any{"path": ".", "format": "text"})
	if res.IsError || res.StructuredContent.(map[string]any)["report"] != nil || !strings.Contains(res.Content[0].Text, "preflight text report") {
		t.Errorf("preflight text result = %v / %s", res.IsError, res.Content[0].Text)
	}
	if got := (*calls)[0].args; !equalArgs(got, []string{"check", "-path", root, "-format", "text", "-fail-on", "none"}) {
		t.Errorf("preflight text args = %v", got)
	}
	stdout, stderr, code = "boom", "", 1
	if res = call("agentsec_preflight_check", map[string]any{"path": "."}); !res.IsError {
		t.Errorf("preflight exit 1 should be an error: %s", res.Content[0].Text)
	}
	for _, bad := range []map[string]any{
		{"path": "missing"}, {"path": "../x"}, {"path": ".", "adapter": "Bad Adapter"}, {"path": ".", "adapter": "../x"},
		{"path": ".", "format": "html"}, {"path": ".", "unknown": 1}, {},
	} {
		if r := call("agentsec_preflight_check", bad); !r.IsError {
			t.Errorf("preflight args %v should fail: %s", bad, r.Content[0].Text)
		}
	}

	// --- catalog list + diff ---
	mustWrite(t, filepath.Join(ws, "catalog.json"), `{"schema":"agent-catalog/v1","entries":[]}`)
	mustWrite(t, filepath.Join(ws, "catalog2.json"), `{"schema":"agent-catalog/v1","entries":[]}`)
	stdout, stderr, code = `{"schema":"agent-catalog.list/v1","entries":[{"id":"agent:demo"}]}`, "", 0
	res = call("agentsec_catalog_list", map[string]any{"catalog": "catalog.json", "kind": "agent", "text": "release-agent", "source": "mcpmap", "exposed": true, "limit": 5})
	if res.IsError {
		t.Fatalf("catalog list error: %s", res.Content[0].Text)
	}
	wantArgs = []string{"list", "--catalog", filepath.Join(root, "catalog.json"), "--out", "json", "--kind", "agent", "--text", "release-agent", "--source", "mcpmap", "--exposed", "--limit", "5"}
	if len(*calls) != 1 || (*calls)[0].tool != "catalog" || !equalArgs((*calls)[0].args, wantArgs) {
		t.Errorf("catalog list args = %+v, want %v", *calls, wantArgs)
	}
	if res.StructuredContent.(map[string]any)["report"].(map[string]any)["schema"] != "agent-catalog.list/v1" {
		t.Errorf("catalog list structuredContent = %v", res.StructuredContent)
	}
	for _, bad := range []map[string]any{
		{}, {"catalog": "missing.json"}, {"catalog": "../catalog.json"},
		{"catalog": "catalog.json", "kind": "tool"}, {"catalog": "catalog.json", "text": "-flag"},
		{"catalog": "catalog.json", "source": "-flag"}, {"catalog": "catalog.json", "limit": 5000},
		{"catalog": "catalog.json", "limit": -1}, {"catalog": "catalog.json", "unknown": true},
	} {
		if r := call("agentsec_catalog_list", bad); !r.IsError {
			t.Errorf("catalog list args %v should fail: %s", bad, r.Content[0].Text)
		}
	}
	stdout, stderr, code = `{"schema":"agent-catalog.diff/v1","added":1}`, "", 2
	res = call("agentsec_catalog_diff", map[string]any{"old_catalog": "catalog.json", "new_catalog": "catalog2.json"})
	if res.IsError {
		t.Fatalf("catalog diff error: %s", res.Content[0].Text)
	}
	wantArgs = []string{"diff", filepath.Join(root, "catalog.json"), filepath.Join(root, "catalog2.json"), "--out", "json"}
	if len(*calls) != 1 || (*calls)[0].tool != "catalog" || !equalArgs((*calls)[0].args, wantArgs) {
		t.Errorf("catalog diff args = %+v, want %v", *calls, wantArgs)
	}
	sc = res.StructuredContent.(map[string]any)
	if sc["exit_code"].(float64) != 2 || sc["is_error"] != false || sc["report"].(map[string]any)["added"].(float64) != 1 {
		t.Errorf("catalog diff structuredContent = %v", sc)
	}
	stdout, stderr, code = "diff text\n", "", 2
	res = call("agentsec_catalog_diff", map[string]any{"old_catalog": "catalog.json", "new_catalog": "catalog2.json", "format": "text"})
	if res.IsError || res.StructuredContent.(map[string]any)["report"] != nil || !strings.HasSuffix(res.Content[0].Text, "[agentsec exit code: 2]") {
		t.Errorf("catalog diff text = %v / %s", res.IsError, res.Content[0].Text)
	}
	for _, bad := range []map[string]any{
		{}, {"old_catalog": "catalog.json"}, {"old_catalog": "missing.json", "new_catalog": "catalog.json"},
		{"old_catalog": "catalog.json", "new_catalog": "../catalog.json"}, {"old_catalog": "catalog.json", "new_catalog": "catalog2.json", "format": "html"},
	} {
		if r := call("agentsec_catalog_diff", bad); !r.IsError {
			t.Errorf("catalog diff args %v should fail: %s", bad, r.Content[0].Text)
		}
	}

	// Missing tools report clearly.
	for tool, toolName := range map[string]string{
		"agentsec_trustgate_scan":        "trustgate",
		"agentsec_preflight_detect_scan": "preflight-detect",
		"agentsec_mcpmap_plan":           "mcpmap",
		"agentsec_aig_analyze":           "aig",
		"agentsec_preflight_check":       "preflight",
		"agentsec_catalog_list":          "catalog",
		"agentsec_catalog_diff":          "catalog",
	} {
		s2, _ := testServer(t, ws, toolName)
		args := map[string]any{
			"agentsec_trustgate_scan":        map[string]any{"path": "."},
			"agentsec_preflight_detect_scan": map[string]any{"path": "traces.jsonl"},
			"agentsec_mcpmap_plan":           map[string]any{"scope": "scope.yaml"},
			"agentsec_aig_analyze":           map[string]any{"snapshot": "snapshot.json"},
			"agentsec_preflight_check":       map[string]any{"path": "."},
			"agentsec_catalog_list":          map[string]any{"catalog": "catalog.json"},
			"agentsec_catalog_diff":          map[string]any{"old_catalog": "catalog.json", "new_catalog": "catalog2.json"},
		}[tool]
		r := callTool(t, s2, tool, args)
		if !r.IsError || !strings.Contains(r.Content[0].Text, "required tool not installed: "+toolName) {
			t.Errorf("%s missing tool = %v", tool, r.Content[0].Text)
		}
	}
}

func TestAuditLogRateLimitAndProgress(t *testing.T) {
	// Audit log: one JSON line per call, with exit code, error flag, args and duration.
	ws := t.TempDir()
	var audit bytes.Buffer
	srv, err := New(Options{Workspace: ws, BinDir: t.TempDir(), Timeout: 5 * time.Second, AuditLog: &audit, RateLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.CallTool(context.Background(), "agentsec_tools", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.CallTool(context.Background(), "agentsec_validate_preflight", []byte(`{"path":"../escape"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.CallTool(context.Background(), "nope", []byte(`{}`)); err == nil {
		t.Error("unknown tool should return an error")
	}
	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d: %q", len(lines), audit.String())
	}
	var entry struct {
		Time       string `json:"time"`
		Tool       string `json:"tool"`
		Args       string `json:"args"`
		ExitCode   int    `json:"exit_code"`
		IsError    bool   `json:"is_error"`
		DurationMS int64  `json:"duration_ms"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("audit line 0: %v", err)
	}
	if entry.Tool != "agentsec_tools" || entry.ExitCode != 0 || entry.IsError || entry.Time == "" || !strings.Contains(entry.Args, "{}") {
		t.Errorf("audit entry 0 = %+v", entry)
	}
	if err := json.Unmarshal([]byte(lines[1]), &entry); err != nil {
		t.Fatalf("audit line 1: %v", err)
	}
	if entry.Tool != "agentsec_validate_preflight" || entry.ExitCode != 1 || !entry.IsError || !strings.Contains(entry.Args, "../escape") {
		t.Errorf("audit entry 1 = %+v", entry)
	}

	// Rate limit: 1 token bucket, first call allowed, immediate second call denied.
	first := os.Getenv("AGENTSEC_TEST_RATE")
	_ = first
	// RateLimiter unit check uses a fresh server to avoid consuming the audit test's tokens.
	srv2, err := New(Options{Workspace: ws, BinDir: t.TempDir(), RateLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !srv2.AllowRequest() {
		t.Error("first request should be allowed")
	}
	if srv2.AllowRequest() {
		t.Error("second immediate request should be rate limited")
	}
	srv3, _ := New(Options{Workspace: ws, BinDir: t.TempDir()})
	for i := 0; i < 5; i++ {
		if !srv3.AllowRequest() {
			t.Errorf("rate limit should be disabled by default (call %d)", i)
		}
	}
	// HTTP handler returns 429 with Retry-After once the bucket is empty.
	httpSrv := httptest.NewServer(srv2.HTTPHandler(""))
	defer httpSrv.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	post := func() *http.Response {
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := post(); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "1" {
		t.Errorf("rate-limited HTTP = %d retry=%q, want 429", resp.StatusCode, resp.Header.Get("Retry-After"))
	}

	// Progress streaming: recipe step lines and child tool lines reach the emitter.
	ps, _ := testServer(t, ws)
	mustMkdir(t, filepath.Join(ps.Workspace(), "clean"))
	mustWrite(t, filepath.Join(ps.Workspace(), "clean", ".mcp.json"), `{"mcpServers":{}}`)
	ps.streamExecFn = func(ctx context.Context, res toolset.Resolved, args []string, dir string, emit func(string)) (string, string, int) {
		emit("child progress line")
		return "child output\n", "", 0
	}
	var progress []string
	res, err := ps.CallTool(WithProgress(context.Background(), func(line string) { progress = append(progress, line) }), "agentsec_validate_preflight", []byte(`{"path":"clean"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("progress call failed: %s", res.Content[0].Text)
	}
	joined := strings.Join(progress, "\n")
	for _, want := range []string{"[1/1] agentsec agent-preflight check -path", "child progress line"} {
		if !strings.Contains(joined, want) {
			t.Errorf("progress missing %q: %v", want, progress)
		}
	}
	if strings.Contains(joined, "{\n") || len(progress) < 2 {
		t.Errorf("unexpected progress lines: %v", progress)
	}
}

func equalArgs(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}
