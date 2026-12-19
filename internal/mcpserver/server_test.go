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

type execFunc func(ctx context.Context, res toolset.Resolved, args []string, dir string) (string, string, int)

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
	if out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`); out["error"].(map[string]any)["code"].(float64) != -32601 {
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
