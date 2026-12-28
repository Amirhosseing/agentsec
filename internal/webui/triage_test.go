package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/policy"
)

func writeRoleTokens(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "tokens.json")
	content := `{"tokens":[
		{"name":"alice","role":"operator","token":"operator-test-token"},
		{"name":"ci","role":"viewer","token":"viewer-test-token"}
	]}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyAPI(t *testing.T) {
	var audit bytes.Buffer
	srv := newTestServer(t, mcpserver.Options{AuditLog: &audit})
	tokensPath := writeRoleTokens(t, t.TempDir())
	auth, err := mcpserver.LoadTokensFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(HandlerAuth(srv, auth))
	defer ts.Close()
	client := noProxyClient()
	op := "operator-test-token"
	viewer := "viewer-test-token"
	ws := srv.Workspace()

	// Authentication is required.
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/policy", "", "", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET policy without token = %d, want 401", resp.StatusCode)
	}
	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/policy", "", "", viewer, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET policy = %d %s", resp.StatusCode, body)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil || got["schema"] != "agentsec.web.policy/v1" || got["exists"] != false || got["writable"] != false {
		t.Errorf("empty policy response = %s (%v)", body, err)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/policy", "{}", "application/json", op, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/policy = %d, want 405", resp.StatusCode)
	}

	// Viewer cannot create waivers; operator can.
	waiver := `{"tool":"agent-preflight","rule_id":"mcp/plaintext-secret","path":"examples/**","owner":"sec@example.com","reason":"synthetic fixture","expires":"2030-01-01"}`
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/policy/waivers", waiver, "application/json", viewer, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "viewer role") {
		t.Errorf("viewer waiver = %d %s", resp.StatusCode, body)
	}
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/policy/waivers", waiver, "application/json", op, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create waiver = %d %s", resp.StatusCode, body)
	}
	var created struct {
		Rule struct {
			ID      string `json:"id"`
			Tool    string `json:"tool"`
			RuleID  string `json:"rule_id"`
			Path    string `json:"path"`
			Owner   string `json:"owner"`
			Expires string `json:"expires"`
		} `json:"rule"`
		Active bool `json:"active"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("create response: %v (%s)", err, body)
	}
	if !strings.HasPrefix(created.Rule.ID, "waiver-") || len(created.Rule.ID) != len("waiver-")+8 || created.Rule.Tool != "agent-preflight" || !created.Active {
		t.Errorf("created rule = %+v", created)
	}
	// The policy file is written in canonical YAML and parses cleanly.
	pol, err := policy.Load(policyFilePath(ws))
	if err != nil || len(pol.Rules) != 1 || pol.Rules[0].ID != created.Rule.ID || pol.FailOn != "high" {
		t.Fatalf("written policy = %+v (%v)", pol, err)
	}
	rawPolicy, _ := os.ReadFile(policyFilePath(ws))
	if !strings.Contains(string(rawPolicy), "# AgentSec scan policy (agentsec.policy/v1).") {
		t.Errorf("policy file missing standard header:\n%s", rawPolicy)
	}

	// Explicit id + duplicate rejection.
	explicit := `{"id":"allow-demo","owner":"sec@example.com","expires":"2030-01-01","tool":"trustgate","severity":"low"}`
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/policy/waivers", explicit, "application/json", op, ""); resp.StatusCode != http.StatusCreated {
		t.Fatalf("explicit waiver = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/policy/waivers", explicit, "application/json", op, ""); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("duplicate waiver = %d, want 400", resp.StatusCode)
	}

	// GET now lists both rules with active status.
	_, body = do(t, client, http.MethodGet, ts.URL+"/api/policy", "", "", op, "")
	got = map[string]any{}
	if err := json.Unmarshal([]byte(body), &got); err != nil || got["exists"] != true || got["valid"] != true || got["writable"] != true {
		t.Errorf("GET policy after create = %s (%v)", body, err)
	}
	if rules, ok := got["rules"].([]any); !ok || len(rules) != 2 {
		t.Errorf("GET policy rules = %v", got["rules"])
	}

	// Validation errors.
	for _, bad := range []struct {
		body string
		want int
		msg  string
	}{
		{`{"tool":"aig","expires":"2030-01-01"}`, http.StatusBadRequest, "owner is required"},
		{`{"tool":"aig","owner":"me"}`, http.StatusBadRequest, "expires is required"},
		{`{"owner":"me","expires":"2030-01-01"}`, http.StatusBadRequest, "at least one of tool, rule_id or path"},
		{`{"tool":"nope","owner":"me","expires":"2030-01-01"}`, http.StatusBadRequest, "unknown tool"},
		{`{"tool":"aig","owner":"me","expires":"2030-01-01","severity":"none"}`, http.StatusBadRequest, "invalid severity"},
		{`{"tool":"aig","owner":"me","expires":"soon"}`, http.StatusBadRequest, "invalid date"},
		{`{"tool":"aig","owner":"me","expires":"2030-01-01","extra":1}`, http.StatusBadRequest, "body must be"},
	} {
		if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/policy/waivers", bad.body, "application/json", op, ""); resp.StatusCode != bad.want || !strings.Contains(body, bad.msg) {
			t.Errorf("bad waiver %s = %d %s (want %d %q)", bad.body, resp.StatusCode, body, bad.want, bad.msg)
		}
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/policy/waivers", `{"tool":"aig","owner":"me","expires":"2030-01-01"}`, "text/plain", op, ""); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("waiver wrong content type = %d, want 415", resp.StatusCode)
	}

	// Audit log recorded the successful changes with actor and role.
	auditText := audit.String()
	for _, want := range []string{`"tool":"policy_waiver_add"`, `"actor":"alice"`, `"role":"operator"`, `\"id\":\"allow-demo\"`} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit log missing %s:\n%s", want, auditText)
		}
	}
	if strings.Contains(auditText, "operator-test-token") || strings.Contains(auditText, "viewer-test-token") {
		t.Error("audit log must never contain bearer tokens")
	}

	// Delete: viewer forbidden, unknown 404, operator removes the rule.
	if resp, _ := do(t, client, http.MethodDelete, ts.URL+"/api/policy/waivers/allow-demo", "", "", viewer, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer delete = %d, want 403", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodDelete, ts.URL+"/api/policy/waivers/missing", "", "", op, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete unknown = %d, want 404", resp.StatusCode)
	}
	if resp, body := do(t, client, http.MethodDelete, ts.URL+"/api/policy/waivers/allow-demo", "", "", op, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"deleted":"allow-demo"`) {
		t.Errorf("delete = %d %s", resp.StatusCode, body)
	}
	pol, err = policy.Load(policyFilePath(ws))
	if err != nil || len(pol.Rules) != 1 || pol.Rules[0].ID != created.Rule.ID {
		t.Errorf("policy after delete = %+v (%v)", pol, err)
	}

	// Read-only mode refuses policy writes before touching the file.
	ro := newTestServer(t, mcpserver.Options{ReadOnly: true})
	tsRO := httptest.NewServer(Handler(ro, testToken))
	defer tsRO.Close()
	if resp, body := do(t, client, http.MethodPost, tsRO.URL+"/api/policy/waivers", waiver, "application/json", testToken, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "read-only mode") {
		t.Errorf("read-only waiver = %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(policyFilePath(ro.Workspace())); !os.IsNotExist(err) {
		t.Error("read-only mode must not create the policy file")
	}

	// A broken existing policy file is reported as invalid (GET) and rejected (POST).
	brokenSrv := newTestServer(t, mcpserver.Options{})
	brokenTS := httptest.NewServer(Handler(brokenSrv, testToken))
	defer brokenTS.Close()
	if err := os.MkdirAll(filepath.Join(brokenSrv.Workspace(), ".agentsec"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyFilePath(brokenSrv.Workspace()), []byte("version: [broken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resp, body = do(t, client, http.MethodGet, brokenTS.URL+"/api/policy", "", "", testToken, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"valid":false`) || !strings.Contains(body, `"error"`) {
		t.Errorf("broken policy GET = %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, client, http.MethodPost, brokenTS.URL+"/api/policy/waivers", waiver, "application/json", testToken, ""); resp.StatusCode != http.StatusConflict || !strings.Contains(body, "existing policy is invalid") {
		t.Errorf("broken policy POST = %d %s", resp.StatusCode, body)
	}
}

func TestJobDiffAPI(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	jobs := newJobStore()
	mkJob := func(id string, report map[string]any) {
		j := &job{id: id, tool: "agentsec_scan", finished: true}
		if report != nil {
			j.result = &mcpserver.CallResult{StructuredContent: map[string]any{"tool": "agentsec_scan", "exit_code": 2, "report": report}}
		} else {
			j.result = &mcpserver.CallResult{StructuredContent: map[string]any{"tool": "agentsec_tools", "exit_code": 0}}
		}
		jobs.jobs[id] = j
		jobs.order = append(jobs.order, id)
	}
	fromReport := map[string]any{
		"schema": "agentsec.report/v1",
		"findings": []any{
			map[string]any{"tool": "aig", "rule_id": "AIG-001", "severity": "high", "file": "a.json", "fingerprint": "11111111111111111111111111111111"},
			map[string]any{"tool": "trustgate", "rule_id": "TG-003", "severity": "critical", "file": ".github/workflows/x.yml", "fingerprint": "22222222222222222222222222222222"},
		},
	}
	toReport := map[string]any{
		"schema": "agentsec.report/v1",
		"tools":  []any{map[string]any{"name": "trustgate", "status": "ran"}},
		"findings": []any{
			map[string]any{"tool": "aig", "rule_id": "AIG-001", "severity": "high", "file": "a.json", "fingerprint": "11111111111111111111111111111111"},
			map[string]any{"tool": "trustgate", "rule_id": "TG-010", "severity": "critical", "file": ".github/workflows/x.yml", "fingerprint": "33333333333333333333333333333333"},
		},
	}
	idA := strings.Repeat("a", 32)
	idB := strings.Repeat("b", 32)
	idOther := strings.Repeat("c", 32)
	mkJob(idA, fromReport)
	mkJob(idB, toReport)
	mkJob(idOther, nil)

	call := func(target string, method string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.Host = "127.0.0.1:8080"
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		handleJobDiff(rec, req, srv, nil, jobs, idB)
		return rec
	}
	rec := call("/api/jobs/"+idB+"/diff?against="+idA, http.MethodGet)
	if rec.Code != http.StatusOK {
		t.Fatalf("job diff = %d %s", rec.Code, rec.Body.String())
	}
	var diff struct {
		Schema string `json:"schema"`
		From   struct {
			ID string `json:"id"`
		} `json:"from"`
		To struct {
			ID string `json:"id"`
		} `json:"to"`
		New       []map[string]any `json:"new"`
		Fixed     []map[string]any `json:"fixed"`
		Changed   []map[string]any `json:"changed"`
		Unchanged int              `json:"unchanged"`
		Summary   struct {
			New     int `json:"new"`
			Fixed   int `json:"fixed"`
			Changed int `json:"changed"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &diff); err != nil {
		t.Fatalf("diff JSON: %v (%s)", err, rec.Body.String())
	}
	if diff.Schema != "agentsec.report.diff/v1" || diff.From.ID != idA || diff.To.ID != idB {
		t.Errorf("diff header = %+v", diff)
	}
	if diff.Summary.New != 1 || diff.Summary.Fixed != 1 || diff.Summary.Changed != 0 || diff.Unchanged != 1 || len(diff.New) != 1 || len(diff.Fixed) != 1 || diff.New[0]["rule_id"] != "TG-010" || diff.Fixed[0]["rule_id"] != "TG-003" {
		t.Errorf("diff body = %+v", diff)
	}

	// Errors: missing/unknown against, non-scan job, wrong method.
	if rec := call("/api/jobs/"+idB+"/diff", http.MethodGet); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "against") {
		t.Errorf("missing against = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("/api/jobs/"+idB+"/diff?against=deadbeef", http.MethodGet); rec.Code != http.StatusNotFound {
		t.Errorf("invalid against = %d, want 404", rec.Code)
	}
	rec = call("/api/jobs/"+idB+"/diff?against="+idOther, http.MethodGet)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "agentsec_scan") {
		t.Errorf("non-scan job diff = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("/api/jobs/"+idB+"/diff?against="+idA, http.MethodPost); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST diff = %d, want 405", rec.Code)
	}
}
