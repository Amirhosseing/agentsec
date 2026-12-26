package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/agentsec/internal/toolset"
)

func writeTokensFile(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAuthTokensAndRoles(t *testing.T) {
	// A nil/empty authenticator means no auth is configured.
	var none *Authenticator
	if none.Required() || none.Describe() != "no auth (loopback only)" {
		t.Errorf("nil auth Required=%v Describe=%q", none.Required(), none.Describe())
	}
	if NewSingleToken("   ") != nil {
		t.Error("empty single token should return nil")
	}
	single := NewSingleToken("s3cret")
	if !single.Required() || single.Describe() != "bearer token required" {
		t.Errorf("single auth = %v %q", single.Required(), single.Describe())
	}
	if p, ok := single.Authenticate("Bearer s3cret"); !ok || p.Name != "default" || p.Role != RoleOperator {
		t.Errorf("single auth valid = %+v %v", p, ok)
	}
	if p, ok := single.Authenticate("bearer s3cret"); !ok || p.Role != RoleOperator {
		t.Errorf("lowercase scheme = %+v %v", p, ok)
	}
	for _, bad := range []string{"", "Bearer wrong", "Basic s3cret", "s3cret", "Bearer "} {
		if _, ok := single.Authenticate(bad); ok {
			t.Errorf("single auth accepted %q", bad)
		}
	}

	dir := t.TempDir()
	viewerSum := sha256.Sum256([]byte("viewer-secret"))
	valid := `{"tokens":[
		{"name":"alice","role":"operator","token":"op-secret"},
		{"name":"ci-viewer","role":"viewer","sha256":"` + hex.EncodeToString(viewerSum[:]) + `"}
	]}`
	auth, err := LoadTokensFile(writeTokensFile(t, dir, valid))
	if err != nil {
		t.Fatal(err)
	}
	if !auth.Required() || auth.Describe() != "2 role tokens required" {
		t.Errorf("tokens Describe = %q", auth.Describe())
	}
	if p, ok := auth.Authenticate("Bearer op-secret"); !ok || p.Name != "alice" || p.Role != RoleOperator {
		t.Errorf("operator auth = %+v %v", p, ok)
	}
	if p, ok := auth.Authenticate("Bearer nope"); ok {
		t.Errorf("wrong token accepted: %+v", p)
	}
	// The sha256 entry authenticates its plaintext token as the viewer.
	if p, ok := auth.Authenticate("Bearer viewer-secret"); !ok || p.Name != "ci-viewer" || p.Role != RoleViewer {
		t.Errorf("sha256 auth = %+v %v", p, ok)
	}

	invalid := map[string]string{
		"empty":         `{}`,
		"empty list":    `{"tokens":[]}`,
		"bad json":      `{"tokens":`,
		"unknown field": `{"tokens":[{"name":"a","role":"viewer","token":"x","extra":1}]}`,
		"bad name":      `{"tokens":[{"name":"bad name","role":"viewer","token":"x"}]}`,
		"duplicate":     `{"tokens":[{"name":"a","role":"viewer","token":"x"},{"name":"a","role":"operator","token":"y"}]}`,
		"bad role":      `{"tokens":[{"name":"a","role":"admin","token":"x"}]}`,
		"no secret":     `{"tokens":[{"name":"a","role":"viewer"}]}`,
		"both secrets":  `{"tokens":[{"name":"a","role":"viewer","token":"x","sha256":"` + strings.Repeat("0", 64) + `"}]}`,
		"bad sha":       `{"tokens":[{"name":"a","role":"viewer","sha256":"zz"}]}`,
		"long token":    `{"tokens":[{"name":"a","role":"viewer","token":"` + strings.Repeat("x", 5000) + `"}]}`,
	}
	for label, content := range invalid {
		p := writeTokensFile(t, dir, content)
		if _, err := LoadTokensFile(p); err == nil {
			t.Errorf("invalid tokens file (%s) accepted", label)
		}
	}
	if _, err := LoadTokensFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing tokens file accepted")
	}
	if _, err := LoadTokensFile(dir); err == nil {
		t.Error("directory as tokens file accepted")
	}

	// Role enforcement: viewers only see and call read-only tools.
	ws := t.TempDir()
	s, _ := testServer(t, ws)
	viewer := WithPrincipal(context.Background(), Principal{Name: "ci", Role: RoleViewer})
	if _, err := s.CallTool(viewer, "agentsec_run_catalog", []byte(`{"catalog":"c.json","artifacts":["a.json"]}`)); err == nil || !strings.Contains(err.Error(), "role viewer") {
		t.Errorf("viewer writing tool err = %v", err)
	}
	if res, err := s.CallTool(viewer, "agentsec_tools", []byte(`{}`)); err != nil || res.IsError {
		t.Errorf("viewer read-only tool = %+v, %v", res, err)
	}
	if names := s.ToolsFor(Principal{Name: "ci", Role: RoleViewer}); len(names) != 11 {
		t.Errorf("viewer ToolsFor = %v", names)
	}
	if defs := s.ToolDefsFor(Principal{Name: "ci", Role: RoleViewer}); len(defs) != 11 {
		t.Errorf("viewer ToolDefsFor = %d tools", len(defs))
	}
	for _, d := range s.ToolDefsFor(Principal{Name: "ci", Role: RoleViewer}) {
		if !readOnlyTools[d.Name] {
			t.Errorf("viewer sees writing tool %s", d.Name)
		}
	}
	// tools/list over MCP filters by the request principal.
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	resp, _ := s.Handle(viewer, req)
	var out struct {
		Result struct {
			Tools []ToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp, &out); err != nil || len(out.Result.Tools) != 11 {
		t.Errorf("viewer tools/list = %d (%v)", len(out.Result.Tools), err)
	}
	// Operator still sees all 13.
	if names := s.ToolsFor(Principal{Name: "alice", Role: RoleOperator}); len(names) != 13 {
		t.Errorf("operator ToolsFor = %d", len(names))
	}
}

func fakeScanExec(ws string, calls *[]execCall, outputs map[string]func() (string, string, int)) func(context.Context, toolset.Resolved, []string, string) (string, string, int) {
	return func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		if calls != nil {
			*calls = append(*calls, execCall{tool: r.Tool.Name, args: append([]string(nil), args...), dir: dir})
		}
		if fn := outputs[r.Tool.Name]; fn != nil {
			return fn()
		}
		return `{"findings":[]}`, "", 0
	}
}

func TestScanToolAndProgressNotifications(t *testing.T) {
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, "app", ".mcp.json"), `{"mcpServers":{}}`)
	mustWrite(t, filepath.Join(ws, "snap.json"), `{"schema":"agent-identity-graph/v1"}`)
	s, calls := testServer(t, ws)
	root := s.Workspace()
	s.execFn = fakeScanExec(ws, calls, map[string]func() (string, string, int){
		"agent-preflight": func() (string, string, int) {
			return `{"files":1,"findings":[{"rule_id":"mcp/plaintext-secret","title":"Literal secret","severity":"error","message":"literal secret","suggestion":"use a reference","file":"` + filepath.ToSlash(filepath.Join(root, "app", ".mcp.json")) + `","line":7}]}`, "", 0
		},
		"aig": func() (string, string, int) {
			return `{"schema":"agent-identity-graph.report/v1","findings":[{"rule_id":"AIG-001","title":"Admin reachable","severity":"critical","summary":"admin path","remediation":"scope down"}]}`, "", 0
		},
	})

	// Default JSON format: findings reach high -> exit 2, successful result with parsed report.
	res := callTool(t, s, "agentsec_scan", map[string]any{"path": "."})
	if res.IsError {
		t.Fatalf("scan error: %s", res.Content[0].Text)
	}
	sc := res.StructuredContent.(map[string]any)
	if sc["exit_code"].(float64) != 2 || sc["is_error"] != false || sc["tool"] != "agentsec_scan" {
		t.Errorf("scan structuredContent = %v", sc)
	}
	report := sc["report"].(map[string]any)
	if report["schema"] != "agentsec.report/v1" || report["fail_on"] != "high" {
		t.Errorf("scan report = %v", report)
	}
	summary := report["summary"].(map[string]any)
	if summary["findings"].(float64) != 2 || summary["high"].(float64) != 1 || summary["critical"].(float64) != 1 || summary["exit_code"].(float64) != 2 || summary["max_severity"] != "critical" {
		t.Errorf("scan summary = %v", summary)
	}
	findings := report["findings"].([]any)
	if len(findings) != 2 {
		t.Fatalf("findings = %v", findings)
	}
	first := findings[0].(map[string]any)
	if first["tool"] != "agent-preflight" || first["rule_id"] != "mcp/plaintext-secret" || first["severity"] != "high" || first["file"] != "app/.mcp.json" {
		t.Errorf("first finding = %v", first)
	}
	toolRows := report["tools"].([]any)
	if len(toolRows) != 5 {
		t.Fatalf("tools = %d", len(toolRows))
	}
	// Verify scanner arguments carry absolute paths and fail-on none.
	for _, c := range *calls {
		joined := strings.Join(c.args, " ")
		if !strings.Contains(joined, root) || !strings.Contains(joined, "none") && c.tool != "preflight-detect" && c.tool != "aig" {
			t.Errorf("unexpected scanner args %s: %v", c.tool, c.args)
		}
		if c.tool == "trustgate" && (len(c.args) == 0 || c.args[0] != "scan") {
			t.Errorf("trustgate args = %v", c.args)
		}
	}

	// Tool subset + fail_on none -> exit 0.
	res = callTool(t, s, "agentsec_scan", map[string]any{"tools": []string{"agent-preflight"}, "fail_on": "none"})
	sc = res.StructuredContent.(map[string]any)
	if res.IsError || sc["exit_code"].(float64) != 0 {
		t.Errorf("fail_on none scan = %v %s", sc, res.Content[0].Text)
	}
	if len(sc["report"].(map[string]any)["tools"].([]any)) != 1 {
		t.Errorf("subset tools = %v", sc["report"])
	}
	// Text format ends with the exit-code suffix and has no report.
	res = callTool(t, s, "agentsec_scan", map[string]any{"format": "text"})
	if res.IsError || res.StructuredContent.(map[string]any)["report"] != nil || !strings.HasSuffix(res.Content[0].Text, "[agentsec exit code: 2]") || !strings.Contains(res.Content[0].Text, "findings (2)") {
		t.Errorf("scan text = %v / %s", res.IsError, res.Content[0].Text)
	}
	// SARIF output is a SARIF 2.1.0 document with tool-prefixed rule ids.
	res = callTool(t, s, "agentsec_scan", map[string]any{"format": "sarif"})
	if res.IsError || res.StructuredContent.(map[string]any)["report"] != nil || !strings.Contains(res.Content[0].Text, `"version": "2.1.0"`) || !strings.Contains(res.Content[0].Text, "agent-preflight:mcp/plaintext-secret") || !strings.HasSuffix(res.Content[0].Text, "[agentsec exit code: 2]") {
		t.Errorf("scan sarif = %s", res.Content[0].Text[:min(400, len(res.Content[0].Text))])
	}
	// repo + context + tools array reaches trustgate.
	mustWrite(t, filepath.Join(ws, "ctx.json"), `{}`)
	*calls = nil
	res = callTool(t, s, "agentsec_scan", map[string]any{"tools": []string{"trustgate"}, "repo": "acme/payments", "context": "ctx.json"})
	if res.IsError {
		t.Fatalf("trustgate scan error: %s", res.Content[0].Text)
	}
	found := false
	for _, c := range *calls {
		if c.tool == "trustgate" && equalArgs(c.args, []string{"scan", "--out", "json", "--fail-on", "none", "--repo", "acme/payments", "--context", filepath.Join(root, "ctx.json"), root}) {
			found = true
		}
	}
	if !found {
		t.Errorf("trustgate scan args not found in %+v", *calls)
	}
	// Baseline mode: an empty baseline marks every finding new; re-using the
	// previous report as baseline marks findings existing and exits 0.
	mustWrite(t, filepath.Join(ws, "baseline-empty.json"), `{"schema":"agentsec.report/v1","findings":[]}`)
	res = callTool(t, s, "agentsec_scan", map[string]any{"tools": []string{"aig"}, "baseline": "baseline-empty.json"})
	if res.IsError {
		t.Fatalf("baseline scan error: %s", res.Content[0].Text)
	}
	sc = res.StructuredContent.(map[string]any)
	repMap := sc["report"].(map[string]any)
	if sc["exit_code"].(float64) != 2 {
		t.Errorf("baseline scan exit = %v", sc["exit_code"])
	}
	bd := repMap["baseline"].(map[string]any)
	if bd["baseline_findings"].(float64) != 0 || bd["new"].(float64) != 1 || bd["existing"].(float64) != 0 || bd["fixed"].(float64) != 0 {
		t.Errorf("baseline diff = %v", bd)
	}
	if f0 := repMap["findings"].([]any)[0].(map[string]any); f0["status"] != "new" || len(f0["fingerprint"].(string)) != 32 {
		t.Errorf("baseline finding = %v", f0)
	}
	prevJSON, _ := json.Marshal(repMap)
	mustWrite(t, filepath.Join(ws, "previous.json"), string(prevJSON))
	res = callTool(t, s, "agentsec_scan", map[string]any{"tools": []string{"aig"}, "baseline": "previous.json"})
	if res.IsError {
		t.Fatalf("previous baseline scan error: %s", res.Content[0].Text)
	}
	sc = res.StructuredContent.(map[string]any)
	repMap = sc["report"].(map[string]any)
	bd = repMap["baseline"].(map[string]any)
	if sc["exit_code"].(float64) != 0 || bd["new"].(float64) != 0 || bd["existing"].(float64) != 1 {
		t.Errorf("existing baseline scan = exit %v baseline %v", sc["exit_code"], bd)
	}
	// SARIF carries partialFingerprints and suppressions for existing findings.
	sarifRes := callTool(t, s, "agentsec_scan", map[string]any{"tools": []string{"aig"}, "baseline": "previous.json", "format": "sarif"})
	if sarifRes.IsError || !strings.Contains(sarifRes.Content[0].Text, `"partialFingerprints"`) || !strings.Contains(sarifRes.Content[0].Text, `"suppressions"`) {
		t.Errorf("baseline sarif missing fingerprints/suppressions: %s", sarifRes.Content[0].Text[:min(300, len(sarifRes.Content[0].Text))])
	}

	// Policy mode: active rules allow (suppress) findings so the scan exits 0;
	// the report carries a policy block and per-finding decisions.
	mustWrite(t, filepath.Join(ws, "policy.yml"), `version: agentsec.policy/v1
fail_on: high
rules:
  - id: allow-pf-secret
    owner: sec@example.com
    expires: 2099-01-01
    tool: agent-preflight
    rule_id: mcp/plaintext-secret
  - id: allow-aig-admin
    owner: sec@example.com
    expires: 2099-01-01
    tool: aig
`)
	res = callTool(t, s, "agentsec_scan", map[string]any{"policy": "policy.yml"})
	if res.IsError {
		t.Fatalf("policy scan error: %s", res.Content[0].Text)
	}
	sc = res.StructuredContent.(map[string]any)
	repMap = sc["report"].(map[string]any)
	if sc["exit_code"].(float64) != 0 {
		t.Errorf("policy scan exit = %v (report %v)", sc["exit_code"], repMap["summary"])
	}
	polMap := repMap["policy"].(map[string]any)
	if polMap["file"] != "policy.yml" || polMap["version"] != "agentsec.policy/v1" || polMap["rules"].(float64) != 2 || polMap["suppressed"].(float64) != 2 || polMap["overridden"].(float64) != 0 {
		t.Errorf("policy block = %v", polMap)
	}
	for _, raw := range repMap["findings"].([]any) {
		f := raw.(map[string]any)
		pm, _ := f["policy"].(map[string]any)
		if pm == nil || pm["action"] != "allow" || pm["owner"] != "sec@example.com" || f["fails"] == true {
			t.Errorf("policy finding = %v", f)
		}
	}
	// Invalid policy content is rejected with a tool error.
	mustWrite(t, filepath.Join(ws, "bad-policy.yml"), "version: agentsec.policy/v1\nrules:\n  - id: no-owner\n")
	if r := callTool(t, s, "agentsec_scan", map[string]any{"policy": "bad-policy.yml"}); !r.IsError || !strings.Contains(r.Content[0].Text, "owner") {
		t.Errorf("invalid policy should fail: %s", r.Content[0].Text)
	}

	// Validation errors.
	for _, bad := range []map[string]any{
		{"format": "html"}, {"fail_on": "severe"}, {"tools": []string{"catalog"}}, {"tools": []string{""}},
		{"path": "missing"}, {"path": "../escape"}, {"repo": "not-a-repo"}, {"context": "missing.json"}, {"unknown": 1},
		{"baseline": "missing.json"}, {"policy": "missing.yml"}, {"policy": "../escape.yml"}, {"since": "HEAD"},
	} {
		if r := callTool(t, s, "agentsec_scan", bad); !r.IsError {
			t.Errorf("scan args %v should fail: %s", bad, r.Content[0].Text)
		}
	}
	// All scanners missing -> exit 1 -> tool error.
	missingSrv, _ := testServer(t, ws, "agent-preflight", "preflight", "trustgate", "preflight-detect", "aig")
	if r := callTool(t, missingSrv, "agentsec_scan", map[string]any{}); !r.IsError || r.StructuredContent.(map[string]any)["exit_code"].(float64) != 1 {
		t.Errorf("all scanners missing = isError %v %v", r.IsError, r.StructuredContent)
	}

	// MCP progress notifications: HandleStream delivers notifications/progress while the scan runs.
	reqBody := []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"agentsec_scan","arguments":{"tools":["aig"]},"_meta":{"progressToken":"scan-1"}}}`)
	var notes [][]byte
	resp, ok := s.HandleStream(context.Background(), reqBody, func(b []byte) {
		notes = append(notes, append([]byte(nil), b...))
	})
	if !ok || len(resp) == 0 {
		t.Fatal("scan HandleStream produced no response")
	}
	if len(notes) == 0 {
		t.Fatal("expected progress notifications, got none")
	}
	lastProgress := 0.0
	sawScanLine := false
	for i, n := range notes {
		var note struct {
			JSONRPC string `json:"jsonrpc"`
			Method  string `json:"method"`
			Params  struct {
				ProgressToken any     `json:"progressToken"`
				Progress      float64 `json:"progress"`
				Message       string  `json:"message"`
			} `json:"params"`
		}
		if err := json.Unmarshal(n, &note); err != nil {
			t.Fatalf("notification %d not JSON: %v (%s)", i, err, n)
		}
		if note.JSONRPC != "2.0" || note.Method != "notifications/progress" || note.Params.ProgressToken != "scan-1" {
			t.Errorf("notification %d = %+v", i, note)
		}
		if note.Params.Progress <= lastProgress {
			t.Errorf("progress not increasing: %v after %v", note.Params.Progress, lastProgress)
		}
		lastProgress = note.Params.Progress
		if strings.Contains(note.Params.Message, "[scan] aig") {
			sawScanLine = true
		}
	}
	if !sawScanLine {
		t.Errorf("progress messages missing scan lines: %s", bytes.Join(notes, []byte("\n")))
	}
	// Without a progressToken no notifications are produced.
	notes = nil
	reqBody = []byte(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"agentsec_scan","arguments":{"tools":["aig"]}}}`)
	if _, ok := s.HandleStream(context.Background(), reqBody, func(b []byte) { notes = append(notes, b) }); !ok || len(notes) != 0 {
		t.Errorf("notifications without progressToken = %d", len(notes))
	}
	// Stdio transport streams the notification line before the final response.
	var out bytes.Buffer
	input := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"agentsec_scan","arguments":{"tools":["aig"]},"_meta":{"progressToken":7}}}` + "\n"
	if err := s.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("stdio output = %q", out.String())
	}
	if !strings.Contains(lines[0], `"method":"notifications/progress"`) || !strings.Contains(lines[0], `"progressToken":7`) {
		t.Errorf("stdio first line = %s", lines[0])
	}
	if !strings.Contains(lines[len(lines)-1], `"id":11`) {
		t.Errorf("stdio last line = %s", lines[len(lines)-1])
	}
}

func TestHTTPProgressSSEAndRoleAudit(t *testing.T) {
	ws := t.TempDir()
	s, _ := testServer(t, ws)
	s.execFn = fakeScanExec(ws, nil, map[string]func() (string, string, int){
		"aig": func() (string, string, int) {
			return `{"schema":"agent-identity-graph.report/v1","findings":[]}`, "", 0
		},
	})
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}

	// A tools/call with progressToken + Accept: text/event-stream becomes an SSE stream.
	ts := httptest.NewServer(s.HTTPHandler(""))
	defer ts.Close()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"agentsec_scan","arguments":{"tools":["aig"]},"_meta":{"progressToken":"p1"}}}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("progress response = %d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), raw)
	}
	var messages []map[string]any
	for _, block := range strings.Split(string(raw), "\n\n") {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		if !strings.HasPrefix(block, "event: message\ndata: ") {
			t.Fatalf("unexpected SSE block: %q", block)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(block, "event: message\ndata: ")), &m); err != nil {
			t.Fatalf("SSE data not JSON: %v (%q)", err, block)
		}
		messages = append(messages, m)
	}
	if len(messages) < 2 {
		t.Fatalf("SSE messages = %d (%s)", len(messages), raw)
	}
	final := messages[len(messages)-1]
	if final["id"].(float64) != 1 || final["result"] == nil {
		t.Errorf("final SSE message = %v", final)
	}
	gotNote := false
	for _, m := range messages[:len(messages)-1] {
		if m["method"] == "notifications/progress" {
			p := m["params"].(map[string]any)
			if p["progressToken"] == "p1" && p["message"] != "" {
				gotNote = true
			}
		}
	}
	if !gotNote {
		t.Errorf("no progress notification in SSE messages: %v", messages)
	}

	// Without Accept: text/event-stream the response stays plain JSON.
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.HasPrefix(resp2.Header.Get("Content-Type"), "application/json") || !strings.Contains(string(raw2), `"id":1`) {
		t.Errorf("non-SSE response = %d ct=%q", resp2.StatusCode, resp2.Header.Get("Content-Type"))
	}

	// Role tokens over HTTP MCP + audit attribution.
	sumViewer := sha256.Sum256([]byte("viewer-secret"))
	sumOp := sha256.Sum256([]byte("operator-secret"))
	authFile := writeTokensFile(t, t.TempDir(), `{"tokens":[
		{"name":"ci-viewer","role":"viewer","sha256":"`+hex.EncodeToString(sumViewer[:])+`"},
		{"name":"ops","role":"operator","sha256":"`+hex.EncodeToString(sumOp[:])+`"}
	]}`)
	auth, err := LoadTokensFile(authFile)
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	as, _ := testServer(t, ws)
	as.opts.AuditLog = &audit
	as.execFn = fakeScanExec(ws, nil, nil)
	tsAuth := httptest.NewServer(as.HTTPHandlerAuth(auth))
	defer tsAuth.Close()

	post := func(authHeader, body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, tsAuth.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := post("", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", code)
	}
	if code, _ := post("Bearer viewer-secret", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != http.StatusOK {
		t.Errorf("viewer token = %d", code)
	}
	// Viewer tools/list returns 11 tools; viewer writing tool call is rejected.
	_, listResp := post("Bearer viewer-secret", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var listOut struct {
		Result struct {
			Tools []ToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(listResp), &listOut); err != nil || len(listOut.Result.Tools) != 11 {
		t.Errorf("viewer HTTP tools/list = %d (%v)", len(listOut.Result.Tools), err)
	}
	_, callResp := post("Bearer viewer-secret", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"agentsec_run_catalog","arguments":{"catalog":"c.json","artifacts":["a.json"]}}}`)
	if !strings.Contains(callResp, "tool not enabled for role viewer") {
		t.Errorf("viewer writing call response = %s", callResp)
	}
	if _, r := post("Bearer viewer-secret", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"agentsec_tools","arguments":{}}}`); !strings.Contains(r, "structuredContent") {
		t.Errorf("viewer read-only call response = %s", r)
	}
	_, callResp = post("Bearer operator-secret", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"agentsec_tools","arguments":{}}}`)
	if !strings.Contains(callResp, `"structuredContent"`) {
		t.Errorf("operator tools/call response = %s", callResp)
	}
	// Audit lines attribute actor/role/remote IP and never contain tokens.
	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("audit lines = %d: %s", len(lines), audit.String())
	}
	var last struct {
		Tool     string `json:"tool"`
		Actor    string `json:"actor"`
		Role     string `json:"role"`
		RemoteIP string `json:"remote_ip"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatal(err)
	}
	if last.Tool != "agentsec_tools" || last.Actor != "ops" || last.Role != "operator" || last.RemoteIP != "127.0.0.1" {
		t.Errorf("audit attribution = %+v", last)
	}
	if strings.Contains(audit.String(), "operator-secret") || strings.Contains(audit.String(), "viewer-secret") {
		t.Error("audit log leaked a token")
	}

	// TLS config validation.
	if conf, err := LoadTLSConfig("", ""); conf != nil || err != nil {
		t.Errorf("empty TLS config = %v, %v", conf, err)
	}
	if _, err := LoadTLSConfig("cert.pem", ""); err == nil || !strings.Contains(err.Error(), "together") {
		t.Errorf("TLS cert without key = %v", err)
	}
	if _, err := LoadTLSConfig(filepath.Join(ws, "missing.pem"), filepath.Join(ws, "missing.key")); err == nil {
		t.Error("missing TLS files should error")
	}
}

func TestResourcesPromptsAndPreview(t *testing.T) {
	ws := t.TempDir()
	mustWrite(t, filepath.Join(ws, "notes.txt"), "hello preview\n")
	mustWrite(t, filepath.Join(ws, "sub", "nested.json"), `{"ok":true}`)
	mustWrite(t, filepath.Join(ws, "sub", ".hidden"), "hidden\n")
	mustWrite(t, filepath.Join(ws, "big.txt"), strings.Repeat("a", MaxPreviewBytes+100))
	mustWrite(t, filepath.Join(ws, "data.bin"), "abc\x00def")
	mustMkdir(t, filepath.Join(ws, ".git"))
	// A symlink escaping the workspace must never be listed or read.
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret.txt"), "secret")
	symlinkOK := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(ws, "escape.txt")) == nil
	s, _ := testServer(t, ws)

	// PreviewFile semantics.
	p, err := s.PreviewFile("notes.txt")
	if err != nil || p.Text != "hello preview\n" || p.Size != 14 || p.Truncated || p.Binary {
		t.Errorf("preview notes = %+v, %v", p, err)
	}
	p, err = s.PreviewFile("big.txt")
	if err != nil || !p.Truncated || len(p.Text) != MaxPreviewBytes || p.Binary {
		t.Errorf("preview big = truncated %v len %d err %v", p.Truncated, len(p.Text), err)
	}
	p, err = s.PreviewFile("data.bin")
	if err != nil || !p.Binary || p.Text != "" {
		t.Errorf("preview binary = %+v, %v", p, err)
	}
	for _, bad := range []string{"missing.txt", "sub", "../outside", "/abs"} {
		if _, err := s.PreviewFile(bad); err == nil {
			t.Errorf("preview %q should fail", bad)
		}
	}
	if symlinkOK {
		if _, err := s.PreviewFile("escape.txt"); err == nil || !strings.Contains(err.Error(), "outside") {
			t.Errorf("preview escaping symlink err = %v", err)
		}
	}

	// resources/list lists regular workspace files only (no .git, no escaping symlink).
	out, _ := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`)
	resources := out["result"].(map[string]any)["resources"].([]any)
	uris := map[string]bool{}
	for _, raw := range resources {
		r := raw.(map[string]any)
		uris[r["uri"].(string)] = true
		if r["name"] == "" || r["description"] == "" {
			t.Errorf("resource missing name/description: %v", r)
		}
	}
	for _, want := range []string{"agentsec://workspace/notes.txt", "agentsec://workspace/sub/nested.json", "agentsec://workspace/sub/.hidden", "agentsec://workspace/big.txt"} {
		if !uris[want] {
			t.Errorf("resources/list missing %s: %v", want, uris)
		}
	}
	if uris["agentsec://workspace/escape.txt"] || uris["agentsec://workspace/.git"] {
		t.Errorf("resources/list leaked symlink or .git: %v", uris)
	}

	// resources/read returns bounded text and rejects binary/invalid URIs.
	read := func(params string) (map[string]any, bool) {
		resp, ok := rpc(t, s, `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":`+params+`}`)
		if !ok {
			t.Fatalf("resources/read no response")
		}
		if e, isErr := resp["error"]; isErr {
			return e.(map[string]any), false
		}
		return resp["result"].(map[string]any), true
	}
	resMap, ok := read(`{"uri":"agentsec://workspace/notes.txt"}`)
	if !ok {
		t.Fatalf("read notes error = %v", resMap)
	}
	contents := resMap["contents"].([]any)[0].(map[string]any)
	if contents["text"] != "hello preview\n" || contents["uri"] != "agentsec://workspace/notes.txt" || contents["mimeType"] != "text/plain" {
		t.Errorf("read notes contents = %v", contents)
	}
	resMap, ok = read(`{"uri":"agentsec://workspace/big.txt"}`)
	if !ok || len(resMap["contents"].([]any)[0].(map[string]any)["text"].(string)) != MaxPreviewBytes {
		t.Errorf("read big = %v", ok)
	}
	for _, bad := range []struct {
		params string
		code   float64
	}{
		{`{"uri":"agentsec://workspace/data.bin"}`, -32602},
		{`{"uri":"agentsec://workspace/missing.txt"}`, -32002},
		{`{"uri":"agentsec://workspace/../escape.txt"}`, -32602},
		{`{"uri":"file:///etc/passwd"}`, -32602},
		{`{"uri":"agentsec://workspace/sub"}`, -32002},
		{`{}`, -32602},
	} {
		if resMap, ok := read(bad.params); ok || resMap["code"].(float64) != bad.code {
			t.Errorf("read %s = %v (ok=%v), want code %v", bad.params, resMap, ok, bad.code)
		}
	}

	// prompts/list and prompts/get.
	out, _ = rpc(t, s, `{"jsonrpc":"2.0","id":3,"method":"prompts/list"}`)
	prompts := out["result"].(map[string]any)["prompts"].([]any)
	promptNames := map[string]bool{}
	for _, raw := range prompts {
		promptNames[raw.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"scan-workspace", "validate-preflight", "catalog-merge", "incident"} {
		if !promptNames[want] {
			t.Errorf("prompts/list missing %s: %v", want, promptNames)
		}
	}
	getPrompt := func(params string) (map[string]any, bool) {
		resp, _ := rpc(t, s, `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":`+params+`}`)
		if e, isErr := resp["error"]; isErr {
			return e.(map[string]any), false
		}
		return resp["result"].(map[string]any), true
	}
	pr, ok := getPrompt(`{"name":"validate-preflight","arguments":{"path":"agent-preflight/clean","catalog":"catalog.json"}}`)
	if !ok {
		t.Fatalf("prompt get error = %v", pr)
	}
	msg := pr["messages"].([]any)[0].(map[string]any)
	text := msg["content"].(map[string]any)["text"].(string)
	if msg["role"] != "user" || !strings.Contains(text, "agentsec_validate_preflight") || !strings.Contains(text, "agent-preflight/clean") || !strings.Contains(text, "catalog.json") {
		t.Errorf("validate-preflight prompt = %v", pr)
	}
	pr, ok = getPrompt(`{"name":"scan-workspace"}`)
	if !ok || !strings.Contains(pr["messages"].([]any)[0].(map[string]any)["content"].(map[string]any)["text"].(string), "agentsec_scan") {
		t.Errorf("scan-workspace prompt = %v", pr)
	}
	for _, bad := range []string{
		`{"name":"validate-preflight"}`, // missing required path
		`{"name":"catalog-merge","arguments":{"catalog":"c.json"}}`,
		`{"name":"nope"}`,
		`{}`,
	} {
		if res, ok := getPrompt(bad); ok || res["code"].(float64) != -32602 {
			t.Errorf("getPrompt %s = %v (ok=%v), want -32602", bad, res, ok)
		}
	}
}

func TestMetricsCounters(t *testing.T) {
	ws := t.TempDir()
	s, _ := testServer(t, ws)
	s.opts.RateLimit = 1
	s.rateTokens = 1
	s.rateLast = time.Now()
	if _, err := s.CallTool(context.Background(), "agentsec_tools", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CallTool(context.Background(), "agentsec_validate_preflight", []byte(`{"path":"../escape"}`)); err != nil {
		t.Fatal(err)
	}
	if !s.AllowRequest() {
		t.Error("first rate-limit request should be allowed")
	}
	if s.AllowRequest() {
		t.Error("second rate-limit request should be denied")
	}
	text := s.MetricsText()
	for _, want := range []string{
		`agentsec_build_info{version="`,
		`agentsec_tool_calls_total{tool="agentsec_tools",status="ok"} 1`,
		`agentsec_tool_calls_total{tool="agentsec_validate_preflight",status="error"} 1`,
		`agentsec_tool_duration_seconds_bucket{tool="agentsec_tools",le="0.01"}`,
		`agentsec_tool_duration_seconds_bucket{tool="agentsec_tools",le="+Inf"} 1`,
		`agentsec_tool_duration_seconds_count{tool="agentsec_tools"} 1`,
		`agentsec_rate_limited_total 1`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "agentsec_run_catalog") {
		t.Errorf("uncalled tool should not appear in metrics:\n%s", text)
	}
}
