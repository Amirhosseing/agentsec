package webui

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
	"testing"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
)

const testToken = "web-test-token-0123456789"

func newTestServer(t *testing.T, opts mcpserver.Options) *mcpserver.Server {
	t.Helper()
	opts.Workspace = t.TempDir()
	if opts.BinDir == "" {
		opts.BinDir = t.TempDir()
	}
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	s, err := mcpserver.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func noProxyClient() *http.Client {
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
}

func do(t *testing.T, client *http.Client, method, url, body, contentType, token, origin string) (*http.Response, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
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

func TestStaticAndSecurityHeaders(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	ts := httptest.NewServer(Handler(srv, testToken))
	defer ts.Close()
	client := noProxyClient()

	resp, body := do(t, client, http.MethodGet, ts.URL+"/", "", "", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "AgentSec Web") || !strings.Contains(body, "/static/app.js") {
		t.Fatalf("index = %d %q", resp.StatusCode, body[:min(len(body), 200)])
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("index content-type = %q", ct)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %q", want, csp)
		}
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("missing security headers: %v", resp.Header)
	}
	// The page and scripts must not reference external origins (offline GUI).
	for _, forbidden := range []string{"http://", "https://", "<script>", " onclick="} {
		if strings.Contains(body, forbidden) {
			t.Errorf("index.html contains forbidden inline/external content %q", forbidden)
		}
	}
	for _, path := range []string{"/static/app.js", "/static/style.css", "/index.html"} {
		resp, body := do(t, client, http.MethodGet, ts.URL+path, "", "", "", "")
		if resp.StatusCode != http.StatusOK || len(body) < 100 {
			t.Errorf("%s = %d (%d bytes)", path, resp.StatusCode, len(body))
		}
		if strings.Contains(body, "https://") || strings.Contains(body, "http://") {
			t.Errorf("%s references an external origin", path)
		}
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/static/app.js", "", "", "", ""); !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/javascript") {
		t.Errorf("app.js content-type = %q", resp.Header.Get("Content-Type"))
	}
	for _, path := range []string{"/static/missing.js", "/static/../webui.go", "/nope"} {
		if resp, _ := do(t, client, http.MethodGet, ts.URL+path, "", "", "", ""); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, resp.StatusCode)
		}
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/", "{}", "application/json", "", ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST / = %d, want 405", resp.StatusCode)
	}
	// /healthz is public and JSON.
	resp, body = do(t, client, http.MethodGet, ts.URL+"/healthz", "", "", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"ok":true`) || !strings.Contains(body, `"service":"agentsec"`) {
		t.Errorf("healthz = %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("healthz cache-control = %q", resp.Header.Get("Cache-Control"))
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/healthz", "", "", "", ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405", resp.StatusCode)
	}
}

func TestAPIAuthAndOrigin(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	ts := httptest.NewServer(Handler(srv, testToken))
	defer ts.Close()
	client := noProxyClient()

	// Token configured: all API requests need the bearer token.
	for _, tc := range []struct {
		method, path, body, contentType string
	}{
		{http.MethodGet, "/api/tools", "", ""},
		{http.MethodPost, "/api/tool/agentsec_tools", "{}", "application/json"},
	} {
		resp, body := do(t, client, tc.method, ts.URL+tc.path, tc.body, tc.contentType, "", "")
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s %s without token = %d %s", tc.method, tc.path, resp.StatusCode, body)
		}
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/tools", "", "", "wrong-token", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token = %d", resp.StatusCode)
	}
	// Valid token: works even with a cross-origin header (browsers never attach the token automatically).
	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/tools", "", "", testToken, "https://evil.example")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"schema":"agentsec.web.tools/v1"`) {
		t.Errorf("valid token + origin = %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("api cache-control = %q", resp.Header.Get("Cache-Control"))
	}

	// No token (loopback-only mode): cross-origin API calls are rejected, same-origin works.
	open := httptest.NewServer(Handler(srv, ""))
	defer open.Close()
	if resp, body := do(t, client, http.MethodGet, open.URL+"/api/tools", "", "", "", "https://evil.example"); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "forbidden origin") {
		t.Errorf("no-token cross-origin GET = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodGet, open.URL+"/api/tools", "", "", "", "http://"+strings.TrimPrefix(open.URL, "http://")); resp.StatusCode != http.StatusOK {
		t.Errorf("no-token same-origin GET = %d", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodPost, open.URL+"/api/tool/agentsec_tools", "{}", "application/json", "", "http://evil.example"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no-token cross-origin POST = %d", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodPost, open.URL+"/api/tool/agentsec_tools", "{}", "application/json", "", "http://"+strings.TrimPrefix(open.URL, "http://")); resp.StatusCode != http.StatusOK {
		t.Errorf("no-token same-origin POST = %d", resp.StatusCode)
	}
	// Loopback Origin on a non-loopback Host is still accepted.
	if resp, _ := do(t, client, http.MethodGet, open.URL+"/api/tools", "", "", "", "http://localhost:3000"); resp.StatusCode != http.StatusOK {
		t.Errorf("no-token loopback origin GET = %d", resp.StatusCode)
	}
}

func TestAPIToolsAndCalls(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	ts := httptest.NewServer(Handler(srv, testToken))
	defer ts.Close()
	client := noProxyClient()

	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/tools", "", "", testToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/tools = %d %s", resp.StatusCode, body)
	}
	var meta struct {
		Schema    string              `json:"schema"`
		Version   string              `json:"version"`
		Workspace string              `json:"workspace"`
		ReadOnly  bool                `json:"read_only"`
		Enabled   []string            `json:"enabled"`
		Tools     []mcpserver.ToolDef `json:"tools"`
	}
	if err := json.Unmarshal([]byte(body), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Schema != "agentsec.web.tools/v1" || meta.Version == "" || meta.Workspace != srv.Workspace() || meta.ReadOnly || len(meta.Tools) != 13 || len(meta.Enabled) != 13 {
		t.Errorf("api/tools meta = %+v", meta)
	}
	if meta.Tools[0].Name != "agentsec_tools" || meta.Tools[0].Annotations == nil || !meta.Tools[0].Annotations.ReadOnlyHint {
		t.Errorf("first tool = %+v", meta.Tools[0])
	}

	// Calling agentsec_tools with no binaries returns a valid tool result.
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "{}", "application/json", testToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST agentsec_tools = %d %s", resp.StatusCode, body)
	}
	var call struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent map[string]any `json:"structuredContent"`
		IsError           bool           `json:"isError"`
	}
	if err := json.Unmarshal([]byte(body), &call); err != nil {
		t.Fatal(err)
	}
	if call.IsError || len(call.Content) != 1 || call.StructuredContent["tool"] != "agentsec_tools" {
		t.Errorf("agentsec_tools response = %s", body)
	}
	var report struct {
		Schema string `json:"schema"`
		Found  int    `json:"found"`
		Total  int    `json:"total"`
	}
	if err := json.Unmarshal([]byte(call.Content[0].Text), &report); err != nil || report.Schema != "agentsec.tools/v1" || report.Total != 8 || report.Found != 0 {
		t.Errorf("agentsec_tools report = %+v (%v)", report, err)
	}

	// Tool-level validation failures are HTTP 200 with isError=true (the GUI renders them as results).
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_validate_preflight", `{"path":"../escape"}`, "application/json", testToken, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"isError":true`) || !strings.Contains(body, "must stay inside the workspace") {
		t.Errorf("escape call = %d %s", resp.StatusCode, body)
	}
	// Empty body is treated as {} and reaches the tool (missing path -> isError result).
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_validate_preflight", "", "application/json", testToken, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"isError":true`) {
		t.Errorf("empty body call = %d %s", resp.StatusCode, body)
	}

	// Protocol-level API errors.
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/tool/nope", "{}", "application/json", testToken, ""); resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "unknown tool") {
		t.Errorf("unknown tool = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/tool/agentsec_tools", "", "", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /api/tool = %d, want 405", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools/extra", "{}", "application/json", testToken, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("nested tool path = %d, want 404", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "{}", "text/plain", testToken, ""); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("wrong content type = %d, want 415", resp.StatusCode)
	}
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "[1,2]", "application/json", testToken, ""); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "JSON object") {
		t.Errorf("array body = %d %s", resp.StatusCode, body)
	}
	big := `{"path":"` + strings.Repeat("a", maxBodyBytes+100) + `"}`
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_validate_preflight", big, "application/json", testToken, ""); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body = %d, want 413", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/nope", "", "", testToken, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown api = %d, want 404", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodDelete, ts.URL+"/api/tools", "", "", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("DELETE /api/tools = %d, want 405", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/tools", "{}", "application/json", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/tools = %d, want 405", resp.StatusCode)
	}
}

func TestReadOnlyAndToolFiltering(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{ReadOnly: true})
	ts := httptest.NewServer(Handler(srv, testToken))
	defer ts.Close()
	client := noProxyClient()

	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/tools", "", "", testToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/tools = %d", resp.StatusCode)
	}
	var meta struct {
		ReadOnly bool                `json:"read_only"`
		Enabled  []string            `json:"enabled"`
		Tools    []mcpserver.ToolDef `json:"tools"`
	}
	if err := json.Unmarshal([]byte(body), &meta); err != nil {
		t.Fatal(err)
	}
	if !meta.ReadOnly || len(meta.Tools) != 11 {
		t.Errorf("read-only meta = readOnly %v, %d tools", meta.ReadOnly, len(meta.Tools))
	}
	for _, tool := range meta.Tools {
		if tool.Name == "agentsec_run_catalog" || tool.Name == "agentsec_run_incident" {
			t.Errorf("write tool %s exposed in read-only mode", tool.Name)
		}
	}
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_run_catalog", `{"catalog":"c.json","artifacts":["a.json"]}`, "application/json", testToken, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "not enabled") {
		t.Errorf("write tool in read-only = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "{}", "application/json", testToken, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("read-only agentsec_tools = %d", resp.StatusCode)
	}

	// A --tools allowlist is reflected in /api/tools too.
	sub := newTestServer(t, mcpserver.Options{Tools: []string{"agentsec_tools", "agentsec_validate_preflight"}})
	ts2 := httptest.NewServer(Handler(sub, ""))
	defer ts2.Close()
	_, body = do(t, client, http.MethodGet, ts2.URL+"/api/tools", "", "", "", "")
	if !strings.Contains(body, `"enabled":["agentsec_tools","agentsec_validate_preflight"]`) {
		t.Errorf("subset enabled = %s", body)
	}
	if resp, _ := do(t, client, http.MethodPost, ts2.URL+"/api/tool/agentsec_aig_analyze", `{"snapshot":"s.json"}`, "application/json", "", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("disabled tool = %d, want 403", resp.StatusCode)
	}
}

func TestWorkspaceAndUpload(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	root := srv.Workspace()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "a.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(Handler(srv, testToken))
	defer ts.Close()
	client := noProxyClient()

	// Listing requires auth and stays inside the workspace.
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/workspace?path=.", "", "", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("workspace without token = %d, want 401", resp.StatusCode)
	}
	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/workspace?path=.", "", "", testToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("workspace root = %d %s", resp.StatusCode, body)
	}
	var listing struct {
		Path    string                     `json:"path"`
		Entries []mcpserver.WorkspaceEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(body), &listing); err != nil {
		t.Fatal(err)
	}
	if listing.Path != "." || len(listing.Entries) != 1 || listing.Entries[0].Name != "sub" || !listing.Entries[0].Dir || listing.Entries[0].Path != "sub" {
		t.Errorf("root listing = %+v", listing)
	}
	resp, body = do(t, client, http.MethodGet, ts.URL+"/api/workspace?path=sub", "", "", testToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("workspace sub = %d %s", resp.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &listing); err != nil {
		t.Fatal(err)
	}
	if listing.Path != "sub" || len(listing.Entries) != 1 || listing.Entries[0].Name != "a.txt" || listing.Entries[0].Dir || listing.Entries[0].Size != 2 || listing.Entries[0].Path != "sub/a.txt" {
		t.Errorf("sub listing = %+v", listing)
	}
	for _, q := range []string{"?path=../", "?path=sub/a.txt", "?path=missing"} {
		if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/workspace"+q, "", "", testToken, ""); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("workspace %s = %d, want 400", q, resp.StatusCode)
		}
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/workspace", "{}", "application/json", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST workspace = %d, want 405", resp.StatusCode)
	}

	// Upload: creates a file in the workspace, refuses overwrite unless asked, validates paths/type/size.
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/upload?path=sub/new.txt", "hello", "application/octet-stream", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("upload without token = %d, want 401", resp.StatusCode)
	}
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/upload?path=sub/new.txt", "hello world", "application/octet-stream", testToken, "")
	if resp.StatusCode != http.StatusCreated || !strings.Contains(body, `"size":11`) || !strings.Contains(body, `"path":"sub/new.txt"`) {
		t.Fatalf("upload = %d %s", resp.StatusCode, body)
	}
	if data, err := os.ReadFile(filepath.Join(root, "sub", "new.txt")); err != nil || string(data) != "hello world" {
		t.Errorf("uploaded file = %q, %v", data, err)
	}
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/upload?path=sub/new.txt", "again", "application/octet-stream", testToken, ""); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "already exists") {
		t.Errorf("duplicate upload = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/upload?path=sub/new.txt&overwrite=1", "v2", "application/octet-stream", testToken, ""); resp.StatusCode != http.StatusCreated {
		t.Errorf("overwrite upload = %d, want 201", resp.StatusCode)
	}
	if data, _ := os.ReadFile(filepath.Join(root, "sub", "new.txt")); string(data) != "v2" {
		t.Errorf("overwritten file = %q", data)
	}
	for _, tc := range []struct {
		path, body, ctype string
		want              int
	}{
		{"nope/x.txt", "x", "application/octet-stream", http.StatusBadRequest},
		{"../evil.txt", "x", "application/octet-stream", http.StatusBadRequest},
		{"sub/a.txt", "text", "text/plain", http.StatusUnsupportedMediaType},
		{"sub/big.bin", strings.Repeat("a", maxUploadBytes+10), "application/octet-stream", http.StatusRequestEntityTooLarge},
		{"sub/a.txt", "x", "application/octet-stream", http.StatusBadRequest}, // target is the existing file but it is fine with overwrite=0? no: exists error 400
	} {
		if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/upload?path="+tc.path, tc.body, tc.ctype, testToken, ""); resp.StatusCode != tc.want {
			t.Errorf("upload %s (%s) = %d, want %d (%s)", tc.path, tc.ctype, resp.StatusCode, tc.want, body)
		}
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/upload?path=x", "", "", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET upload = %d, want 405", resp.StatusCode)
	}

	// Read-only servers refuse uploads.
	ro := newTestServer(t, mcpserver.Options{ReadOnly: true})
	tsRO := httptest.NewServer(Handler(ro, ""))
	defer tsRO.Close()
	if resp, body := do(t, client, http.MethodPost, tsRO.URL+"/api/upload?path=x.txt", "x", "application/octet-stream", "", ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "read-only") {
		t.Errorf("read-only upload = %d %s", resp.StatusCode, body)
	}
}

func parseSSE(body string) map[string][]string {
	events := map[string][]string{}
	for _, frame := range strings.Split(body, "\n\n") {
		event, data := "message", ""
		for _, line := range strings.Split(frame, "\n") {
			if strings.HasPrefix(line, "event:") {
				event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				data += strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
		if data != "" {
			events[event] = append(events[event], data)
		}
	}
	return events
}

func TestJobsAPI(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	ts := httptest.NewServer(Handler(srv, testToken))
	defer ts.Close()
	client := noProxyClient()

	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/jobs", `{"tool":"agentsec_tools"}`, "application/json", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("jobs without token = %d, want 401", resp.StatusCode)
	}
	resp, body := do(t, client, http.MethodPost, ts.URL+"/api/jobs", `{"tool":"agentsec_validate_preflight","arguments":{"path":"."}}`, "application/json", testToken, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create job = %d %s", resp.StatusCode, body)
	}
	var created struct {
		ID   string `json:"id"`
		Tool string `json:"tool"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil || len(created.ID) != 32 || created.Tool != "agentsec_validate_preflight" {
		t.Fatalf("created job = %s", body)
	}

	// Stream events: the async job ends with a result (isError because no binaries are installed) and done.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/jobs/"+created.ID+"/events", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	evResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	evBody, _ := io.ReadAll(evResp.Body)
	evResp.Body.Close()
	if evResp.StatusCode != http.StatusOK || !strings.HasPrefix(evResp.Header.Get("Content-Type"), "text/event-stream") || !strings.HasPrefix(evResp.Header.Get("Cache-Control"), "no-cache") {
		t.Fatalf("events response = %d ct=%q cc=%q", evResp.StatusCode, evResp.Header.Get("Content-Type"), evResp.Header.Get("Cache-Control"))
	}
	events := parseSSE(string(evBody))
	if len(events["result"]) != 1 || len(events["done"]) != 1 {
		t.Fatalf("SSE events = %v\n%s", events, evBody)
	}
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent map[string]any `json:"structuredContent"`
		IsError           bool           `json:"isError"`
	}
	if err := json.Unmarshal([]byte(events["result"][0]), &res); err != nil {
		t.Fatalf("result event: %v (%s)", err, events["result"][0])
	}
	if !res.IsError || res.StructuredContent["tool"] != "agentsec_validate_preflight" || len(res.Content) != 1 || !strings.Contains(res.Content[0].Text, "required tool not installed: agent-preflight") {
		t.Errorf("job result = %+v", res)
	}

	// Canceling/removing a known job is accepted; unknown jobs are 404.
	if resp, body := do(t, client, http.MethodDelete, ts.URL+"/api/jobs/"+created.ID, "", "", testToken, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"canceled":true`) {
		t.Errorf("cancel job = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodDelete, ts.URL+"/api/jobs/deadbeef", "", "", testToken, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("cancel unknown job = %d, want 404", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/jobs/not-an-id/events", "", "", testToken, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("events invalid id = %d, want 404", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/jobs/"+created.ID+"/events", "", "", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("events without token = %d, want 401", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/jobs/"+created.ID+"/events", "", "", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST events = %d, want 405", resp.StatusCode)
	}
	resp, body = do(t, client, http.MethodGet, ts.URL+"/api/jobs", "", "", testToken, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"jobs"`) || !strings.Contains(body, `"id":"`+created.ID+`"`) || !strings.Contains(body, `"status":"done"`) {
		t.Errorf("GET jobs = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/jobs", "", "", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET jobs without token = %d, want 401", resp.StatusCode)
	}

	for _, tc := range []struct {
		body, ctype string
		want        int
	}{
		{`{"tool":"nope"}`, "application/json", http.StatusNotFound},
		{`{"arguments":{}}`, "application/json", http.StatusBadRequest},
		{`{"tool":"agentsec_tools","arguments":[1]}`, "application/json", http.StatusBadRequest},
		{`{"tool":"agentsec_tools","extra":1}`, "application/json", http.StatusBadRequest},
		{`{"tool":"agentsec_tools"}`, "text/plain", http.StatusUnsupportedMediaType},
	} {
		if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/jobs", tc.body, tc.ctype, testToken, ""); resp.StatusCode != tc.want {
			t.Errorf("create job %q (%s) = %d, want %d (%s)", tc.body, tc.ctype, resp.StatusCode, tc.want, body)
		}
	}

	// Read-only mode rejects writing tools before any job is created.
	ro := newTestServer(t, mcpserver.Options{ReadOnly: true})
	tsRO := httptest.NewServer(Handler(ro, testToken))
	defer tsRO.Close()
	if resp, body := do(t, client, http.MethodPost, tsRO.URL+"/api/jobs", `{"tool":"agentsec_run_catalog","arguments":{}}`, "application/json", testToken, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "not enabled") {
		t.Errorf("read-only job = %d %s", resp.StatusCode, body)
	}
}

func TestRateLimitAPI(t *testing.T) {
	srv, err := mcpserver.New(mcpserver.Options{Workspace: t.TempDir(), BinDir: t.TempDir(), Timeout: 5 * time.Second, RateLimit: 0.001})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(Handler(srv, ""))
	defer ts.Close()
	client := noProxyClient()
	resp, body := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "{}", "application/json", "", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first tool call = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "{}", "application/json", "", ""); resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "1" {
		t.Errorf("second tool call = %d, want 429 with Retry-After", resp.StatusCode)
	}
	// Metadata and listing endpoints are not rate-limited.
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/tools", "", "", "", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("tools listing after rate limit = %d, want 200", resp.StatusCode)
	}
}

func TestServeShutdown(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, "127.0.0.1:0", srv, "", func(a net.Addr) { ready <- a })
	}()
	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("Serve exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not become ready")
	}
	client := noProxyClient()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr.String()+"/healthz", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"ok":true`)) {
		t.Errorf("healthz over Serve = %d %s", resp.StatusCode, body)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not shut down")
	}
}
