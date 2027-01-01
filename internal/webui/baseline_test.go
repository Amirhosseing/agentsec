package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/scan"
)

func TestBaselineAPI(t *testing.T) {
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
	path := scan.BaselineReportPath(srv.Workspace(), "")

	// Empty state: GET returns exists=false.
	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/baseline", "", "", viewer, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"exists":false`) {
		t.Fatalf("empty baseline GET = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/baseline", "", "", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("baseline GET without token = %d, want 401", resp.StatusCode)
	}

	// Create a baseline report with expiry.
	rep := scan.Report{
		Schema: scan.Schema, Version: "0.9.0", GeneratedAt: "2026-12-27T00:00:00Z", Root: srv.Workspace(), FailOn: "high",
		BaselineMeta: &scan.BaselineReportMeta{CreatedAt: "2026-12-27T00:00:00Z", ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)},
		Findings: []scan.Finding{
			{Tool: "aig", RuleID: "AIG-001", Severity: "high", File: "a.json", Message: "m", Fingerprint: "11111111111111111111111111111111"},
			{Tool: "trustgate", RuleID: "TG-003", Severity: "critical", File: "b.yml", Message: "m2", Fingerprint: "22222222222222222222222222222222"},
		},
	}
	if err := scan.SaveBaselineReport(path, rep); err != nil {
		t.Fatal(err)
	}
	resp, body = do(t, client, http.MethodGet, ts.URL+"/api/baseline", "", "", op, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"findings":2`) || !strings.Contains(body, `"has_expiry":true`) || !strings.Contains(body, `"expired":false`) {
		t.Fatalf("baseline GET = %d %s", resp.StatusCode, body)
	}

	// Expire endpoint: viewer forbidden, operator sets TTL and clears.
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/baseline/expire", `{"ttl":"24h"}`, "application/json", viewer, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer expire = %d %s", resp.StatusCode, body)
	}
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/baseline/expire", `{"ttl":"24h"}`, "application/json", op, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expire = %d %s", resp.StatusCode, body)
	}
	st := scan.InspectBaseline(path, time.Now())
	if !st.HasExpiry || st.Expired {
		t.Fatalf("after expire: %+v", st)
	}
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/baseline/expire", `{"clear":true}`, "application/json", op, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"has_expiry":false`) {
		t.Fatalf("clear expiry = %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/baseline/expire", `{"ttl":"soon"}`, "application/json", op, ""); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "positive Go duration") {
		t.Errorf("bad ttl = %d %s", resp.StatusCode, body)
	}

	// Prune: drop one fingerprint, then clear everything.
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/baseline/prune", `{"drop":["11111111111111111111111111111111"]}`, "application/json", op, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"findings":1`) {
		t.Fatalf("prune drop = %d %s", resp.StatusCode, body)
	}
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/baseline/prune", `{"clear":true}`, "application/json", op, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"findings":0`) {
		t.Fatalf("prune clear = %d %s", resp.StatusCode, body)
	}
	// Audit has both actions, no tokens.
	for _, want := range []string{`"tool":"baseline_expire"`, `"tool":"baseline_prune"`, `"actor":"alice"`} {
		if !strings.Contains(audit.String(), want) {
			t.Errorf("audit missing %s:\n%s", want, audit.String())
		}
	}
	if strings.Contains(audit.String(), "operator-test-token") {
		t.Error("audit contains a token")
	}

	// Read-only refuses baseline writes.
	ro := newTestServer(t, mcpserver.Options{ReadOnly: true})
	tsRO := httptest.NewServer(Handler(ro, testToken))
	defer tsRO.Close()
	if resp, body := do(t, client, http.MethodPost, tsRO.URL+"/api/baseline/prune", `{"clear":true}`, "application/json", testToken, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "read-only mode") {
		t.Errorf("read-only prune = %d %s", resp.StatusCode, body)
	}
}

func TestBaselineDiffAPI(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	path := scan.BaselineReportPath(srv.Workspace(), "")
	rep := scan.Report{
		Schema: scan.Schema, Findings: []scan.Finding{
			{Tool: "aig", RuleID: "AIG-001", Severity: "high", File: "a.json", Fingerprint: "11111111111111111111111111111111"},
		},
	}
	if err := scan.SaveBaselineReport(path, rep); err != nil {
		t.Fatal(err)
	}
	jobs := newJobStore()
	id := strings.Repeat("d", 32)
	jobs.jobs[id] = &job{id: id, tool: "agentsec_scan", finished: true, result: &mcpserver.CallResult{StructuredContent: map[string]any{
		"tool": "agentsec_scan", "exit_code": 2,
		"report": map[string]any{
			"schema": "agentsec.report/v1",
			"findings": []any{
				map[string]any{"tool": "aig", "rule_id": "AIG-001", "severity": "high", "file": "a.json", "fingerprint": "11111111111111111111111111111111"},
				map[string]any{"tool": "trustgate", "rule_id": "TG-010", "severity": "critical", "file": "b.yml", "fingerprint": "22222222222222222222222222222222"},
			},
		},
	}}}
	jobs.order = append(jobs.order, id)
	req := httptest.NewRequest(http.MethodGet, "/api/baseline/diff?against="+id, nil)
	req.Host = "127.0.0.1:8080"
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	handleBaselineDiff(rec, req, srv, nil, jobs)
	if rec.Code != http.StatusOK {
		t.Fatalf("baseline diff = %d %s", rec.Code, rec.Body.String())
	}
	var diff struct {
		Schema string `json:"schema"`
		New    []struct {
			RuleID string `json:"rule_id"`
		} `json:"new"`
		Fixed []struct {
			RuleID string `json:"rule_id"`
		} `json:"fixed"`
		Summary struct {
			New     int `json:"new"`
			Fixed   int `json:"fixed"`
			Changed int `json:"changed"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &diff); err != nil {
		t.Fatal(err)
	}
	if diff.Schema != "agentsec.report.diff/v1" || diff.Summary.New != 1 || diff.Summary.Fixed != 0 || len(diff.New) != 1 || diff.New[0].RuleID != "TG-010" || diff.Summary.Changed != 0 {
		t.Errorf("diff = %+v", diff)
	}
	// Errors: unknown job, not a scan job.
	req2 := httptest.NewRequest(http.MethodGet, "/api/baseline/diff?against=deadbeef", nil)
	req2.Host = "127.0.0.1:8080"
	rec2 := httptest.NewRecorder()
	handleBaselineDiff(rec2, req2, srv, nil, jobs)
	if rec2.Code != http.StatusNotFound {
		t.Errorf("unknown against = %d, want 404", rec2.Code)
	}
	req3 := httptest.NewRequest(http.MethodPost, "/api/baseline/diff?against="+id, nil)
	req3.Host = "127.0.0.1:8080"
	rec3 := httptest.NewRecorder()
	handleBaselineDiff(rec3, req3, srv, nil, jobs)
	if rec3.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST diff = %d, want 405", rec3.Code)
	}
}
