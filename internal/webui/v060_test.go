package webui

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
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

type sseFrame struct {
	ID    string
	Event string
	Data  string
}

func parseSSEFrames(body string) []sseFrame {
	var out []sseFrame
	for _, block := range strings.Split(body, "\n\n") {
		if strings.TrimSpace(block) == "" {
			continue
		}
		f := sseFrame{}
		for _, line := range strings.Split(block, "\n") {
			switch {
			case strings.HasPrefix(line, "id:"):
				f.ID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			case strings.HasPrefix(line, "event:"):
				f.Event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				f.Data += strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
		out = append(out, f)
	}
	return out
}

func makeFinishedJob(lines []string) *job {
	res := mcpserver.CallResult{
		Content:           []mcpserver.Content{{Type: "text", Text: "done-output"}},
		StructuredContent: map[string]any{"tool": "agentsec_tools", "exit_code": 0, "is_error": false, "output": "done-output"},
	}
	j := &job{id: "0123456789abcdef0123456789abcdef", tool: "agentsec_tools", lines: append([]string(nil), lines...), result: &res, finished: true, notify: make(chan struct{}), startedAt: time.Now(), finishedAt: time.Now()}
	return j
}

func TestJobSSEResume(t *testing.T) {
	j := makeFinishedJob([]string{"line-1", "line-2", "line-3"})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJobEvents(w, r, j)
	}))
	defer ts.Close()
	client := noProxyClient()
	get := func(lastID string) []sseFrame {
		req, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return parseSSEFrames(string(body))
	}

	full := get("")
	if len(full) != 5 {
		t.Fatalf("full stream frames = %d: %+v", len(full), full)
	}
	wantIDs := []string{"1", "2", "3", "result", "done"}
	wantEvents := []string{"progress", "progress", "progress", "result", "done"}
	for i, f := range full {
		if f.ID != wantIDs[i] || f.Event != wantEvents[i] {
			t.Errorf("frame %d = %+v, want id %s event %s", i, f, wantIDs[i], wantEvents[i])
		}
	}
	var line string
	_ = json.Unmarshal([]byte(full[1].Data), &line)
	if line != "line-2" {
		t.Errorf("progress data = %q", line)
	}

	// Resuming after progress line 2 replays only line 3, result and done.
	resumed := get("2")
	if len(resumed) != 3 || resumed[0].ID != "3" || resumed[1].Event != "result" || resumed[2].Event != "done" {
		t.Errorf("resume after 2 = %+v", resumed)
	}
	// Resuming after the result only delivers done.
	afterResult := get("result")
	if len(afterResult) != 1 || afterResult[0].ID != "done" {
		t.Errorf("resume after result = %+v", afterResult)
	}
	// A client that already saw done gets just done and the stream closes.
	afterDone := get("done")
	if len(afterDone) != 1 || afterDone[0].Event != "done" {
		t.Errorf("resume after done = %+v", afterDone)
	}
	// Unknown/oversized numeric ids are treated as "everything already sent"
	// for progress, then result + done are delivered.
	future := get("999")
	if len(future) != 2 || future[0].Event != "result" || future[1].Event != "done" {
		t.Errorf("resume after 999 = %+v", future)
	}
	// Malformed ids restart from the beginning.
	malformed := get("not-a-number")
	if len(malformed) != 5 {
		t.Errorf("malformed resume frames = %d", len(malformed))
	}
}

func TestJobSSELiveStream(t *testing.T) {
	j := &job{id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", tool: "agentsec_scan", notify: make(chan struct{}), startedAt: time.Now()}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJobEvents(w, r, j)
	}))
	defer ts.Close()
	client := noProxyClient()
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("live stream = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	j.appendLine("live-1")
	j.appendLine("live-2")
	res := mcpserver.CallResult{Content: []mcpserver.Content{{Type: "text", Text: "ok"}}, StructuredContent: map[string]any{"tool": "agentsec_scan", "exit_code": 2, "is_error": false, "output": "ok"}}
	j.finish(res)
	body, _ := io.ReadAll(resp.Body)
	frames := parseSSEFrames(string(body))
	if len(frames) != 4 || frames[0].Event != "progress" || frames[1].Event != "progress" || frames[2].Event != "result" || frames[3].Event != "done" {
		t.Fatalf("live frames = %+v", frames)
	}
	if frames[0].ID != "1" || frames[1].ID != "2" || frames[2].ID != "result" {
		t.Errorf("live frame ids = %+v", frames)
	}
}

func TestPreviewAndJobSnapshotsAPI(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	root := srv.Workspace()
	writeFile := func(rel string, data []byte) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("notes.txt", []byte("hello preview\n"))
	writeFile("big.txt", bytes.Repeat([]byte("x"), mcpserver.MaxPreviewBytes+50))
	writeFile("bin.dat", []byte("abc\x00def"))
	ts := httptest.NewServer(Handler(srv, testToken))
	defer ts.Close()
	client := noProxyClient()

	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/preview?path=notes.txt", "", "", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("preview without token = %d, want 401", resp.StatusCode)
	}
	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/preview?path=notes.txt", "", "", testToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("preview = %d %s", resp.StatusCode, body)
	}
	var pv struct {
		Path      string `json:"path"`
		Size      int64  `json:"size"`
		Truncated bool   `json:"truncated"`
		Binary    bool   `json:"binary"`
		Text      string `json:"text"`
	}
	if err := json.Unmarshal([]byte(body), &pv); err != nil || pv.Path != "notes.txt" || pv.Text != "hello preview\n" || pv.Size != 14 || pv.Truncated || pv.Binary {
		t.Errorf("preview payload = %s (%v)", body, err)
	}
	_, body = do(t, client, http.MethodGet, ts.URL+"/api/preview?path=big.txt", "", "", testToken, "")
	pv = struct {
		Path      string `json:"path"`
		Size      int64  `json:"size"`
		Truncated bool   `json:"truncated"`
		Binary    bool   `json:"binary"`
		Text      string `json:"text"`
	}{}
	_ = json.Unmarshal([]byte(body), &pv)
	if !pv.Truncated || len(pv.Text) != mcpserver.MaxPreviewBytes {
		t.Errorf("big preview = truncated %v len %d", pv.Truncated, len(pv.Text))
	}
	_, body = do(t, client, http.MethodGet, ts.URL+"/api/preview?path=bin.dat", "", "", testToken, "")
	pv = struct {
		Path      string `json:"path"`
		Size      int64  `json:"size"`
		Truncated bool   `json:"truncated"`
		Binary    bool   `json:"binary"`
		Text      string `json:"text"`
	}{}
	_ = json.Unmarshal([]byte(body), &pv)
	if !pv.Binary || pv.Text != "" || pv.Path != "bin.dat" {
		t.Errorf("binary preview = %+v", pv)
	}
	for _, q := range []string{"?path=missing.txt", "?path=../escape", "?path=/etc/passwd", "?path=."} {
		if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/preview"+q, "", "", testToken, ""); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("preview %s = %d, want 400", q, resp.StatusCode)
		}
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/preview?path=notes.txt", "{}", "application/json", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST preview = %d, want 405", resp.StatusCode)
	}

	// Snapshot endpoint for a finished job returns status, progress lines and result.
	j := makeFinishedJob([]string{"p1", "p2"})
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/jobs", `{"tool":"agentsec_validate_preflight","arguments":{"path":"."}}`, "application/json", testToken, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create job = %d %s", resp.StatusCode, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	// Wait for the job to finish by reading its SSE stream.
	evResp, _ := do(t, client, http.MethodGet, ts.URL+"/api/jobs/"+created.ID+"/events", "", "", testToken, "")
	_ = evResp // body already consumed by do; use snapshot polling below
	deadline := time.Now().Add(5 * time.Second)
	var snap struct {
		ID       string                `json:"id"`
		Tool     string                `json:"tool"`
		Status   string                `json:"status"`
		ExitCode *int                  `json:"exit_code"`
		IsError  bool                  `json:"is_error"`
		Progress []string              `json:"progress"`
		Result   *mcpserver.CallResult `json:"result"`
	}
	for {
		resp, body = do(t, client, http.MethodGet, ts.URL+"/api/jobs/"+created.ID, "", "", testToken, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("job snapshot = %d %s", resp.StatusCode, body)
		}
		if err := json.Unmarshal([]byte(body), &snap); err != nil {
			t.Fatalf("job snapshot JSON: %v", err)
		}
		if snap.Status == "done" || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if snap.Status != "done" || snap.Tool != "agentsec_validate_preflight" || snap.Result == nil || snap.ExitCode == nil || !snap.IsError || *snap.ExitCode != 1 || snap.Result.Content[0].Text == "" {
		t.Errorf("job snapshot = %+v", snap)
	}
	// Unknown job ids are 404 and unsupported methods are 405.
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/jobs/ffffffffffffffffffffffffffffffff", "", "", testToken, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown job snapshot = %d, want 404", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodPut, ts.URL+"/api/jobs/"+created.ID, "", "", testToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT job = %d, want 405", resp.StatusCode)
	}
	// The direct finished job fixture also works through the same snapshot helper.
	snap2 := j.snapshot()
	if snap2.Status != "done" || len(snap2.Progress) != 2 || snap2.Progress[0] != "p1" || snap2.Result == nil || *snap2.ExitCode != 0 {
		t.Errorf("direct job snapshot = %+v", snap2)
	}
}

func TestRoleAuthAndMetricsAPI(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	root := srv.Workspace()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	viewerSum := sha256.Sum256([]byte("viewer-secret-token"))
	tokensPath := filepath.Join(t.TempDir(), "tokens.json")
	tokensJSON := `{"tokens":[
		{"name":"ci-viewer","role":"viewer","sha256":"` + hex.EncodeToString(viewerSum[:]) + `"},
		{"name":"operator","role":"operator","token":"operator-secret-token"}
	]}`
	if err := os.WriteFile(tokensPath, []byte(tokensJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := mcpserver.LoadTokensFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(HandlerAuth(srv, auth))
	defer ts.Close()
	client := noProxyClient()
	const viewerToken = "viewer-secret-token"
	const opToken = "operator-secret-token"

	// Viewer sees only read-only tools and is denied write operations.
	resp, body := do(t, client, http.MethodGet, ts.URL+"/api/tools", "", "", viewerToken, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer tools = %d %s", resp.StatusCode, body)
	}
	var meta struct {
		Enabled []string            `json:"enabled"`
		Tools   []mcpserver.ToolDef `json:"tools"`
		Role    string              `json:"role"`
		Actor   string              `json:"actor"`
	}
	if err := json.Unmarshal([]byte(body), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Role != "viewer" || meta.Actor != "ci-viewer" || len(meta.Tools) != 11 || len(meta.Enabled) != 11 || strings.Contains(strings.Join(meta.Enabled, ","), "agentsec_run_catalog") {
		t.Errorf("viewer meta = role %s actor %s tools %d enabled %v", meta.Role, meta.Actor, len(meta.Tools), meta.Enabled)
	}
	_, body = do(t, client, http.MethodGet, ts.URL+"/api/tools", "", "", opToken, "")
	_ = json.Unmarshal([]byte(body), &meta)
	if meta.Role != "operator" || meta.Actor != "operator" || len(meta.Tools) != 13 {
		t.Errorf("operator meta = role %s actor %s tools %d", meta.Role, meta.Actor, len(meta.Tools))
	}
	denied := []struct {
		method, path, body, ctype string
		want                      int
	}{
		{http.MethodPost, "/api/jobs", `{"tool":"agentsec_run_catalog","arguments":{}}`, "application/json", http.StatusForbidden},
		{http.MethodPost, "/api/tool/agentsec_run_catalog", `{}`, "application/json", http.StatusForbidden},
		{http.MethodPost, "/api/upload?path=sub/new.txt", "x", "application/octet-stream", http.StatusForbidden},
		{http.MethodDelete, "/api/jobs/deadbeef", "", "", http.StatusForbidden},
	}
	for _, tc := range denied {
		if resp, body := do(t, client, tc.method, ts.URL+tc.path, tc.body, tc.ctype, viewerToken, ""); resp.StatusCode != tc.want {
			t.Errorf("viewer %s %s = %d, want %d (%s)", tc.method, tc.path, resp.StatusCode, tc.want, body)
		}
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/workspace?path=sub", "", "", viewerToken, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("viewer workspace = %d", resp.StatusCode)
	}
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/api/preview?path=sub/a.txt", "", "", viewerToken, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("viewer preview = %d", resp.StatusCode)
	}
	// Viewer can start and follow read-only jobs.
	resp, body = do(t, client, http.MethodPost, ts.URL+"/api/jobs", `{"tool":"agentsec_validate_preflight","arguments":{"path":"sub"}}`, "application/json", viewerToken, "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("viewer read-only job = %d %s", resp.StatusCode, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	_, events := do(t, client, http.MethodGet, ts.URL+"/api/jobs/"+created.ID+"/events", "", "", viewerToken, "")
	if !strings.Contains(events, "event: done") {
		t.Errorf("viewer job events missing done: %s", events)
	}

	// Operator can upload and call tools.
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/upload?path=sub/up.txt", "uploaded", "application/octet-stream", opToken, ""); resp.StatusCode != http.StatusCreated {
		t.Errorf("operator upload = %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", `{}`, "application/json", opToken, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("operator tool call = %d %s", resp.StatusCode, body)
	}

	// /metrics requires auth, is Prometheus text and includes tool and job series.
	if resp, _ := do(t, client, http.MethodGet, ts.URL+"/metrics", "", "", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("metrics without token = %d, want 401", resp.StatusCode)
	}
	resp, metrics := do(t, client, http.MethodGet, ts.URL+"/metrics", "", "", viewerToken, "")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics = %d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{
		`agentsec_build_info{version="`,
		`agentsec_tool_calls_total{tool="agentsec_tools",status="ok"} 1`,
		`agentsec_tool_duration_seconds_count{tool="agentsec_tools"} 1`,
		`agentsec_jobs_started_total 1`,
		`agentsec_jobs_active 0`,
		`agentsec_rate_limited_total 0`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q:\n%s", want, metrics)
		}
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/metrics", "", "", opToken, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST metrics = %d, want 405", resp.StatusCode)
	}
}

func TestRateLimitMetric(t *testing.T) {
	srv, err := mcpserver.New(mcpserver.Options{Workspace: t.TempDir(), BinDir: t.TempDir(), Timeout: 5 * time.Second, RateLimit: 0.001})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(Handler(srv, ""))
	defer ts.Close()
	client := noProxyClient()
	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "{}", "application/json", "", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("first call = %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, client, http.MethodPost, ts.URL+"/api/tool/agentsec_tools", "{}", "application/json", "", ""); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second call = %d, want 429", resp.StatusCode)
	}
	resp, metrics := do(t, client, http.MethodGet, ts.URL+"/metrics", "", "", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(metrics, "agentsec_rate_limited_total 1") {
		t.Errorf("metrics after rate limit = %d:\n%s", resp.StatusCode, metrics)
	}
}

// writeSelfSignedCert generates a self-signed certificate for 127.0.0.1 and
// returns the cert/key paths plus a pool that trusts it.
func writeSelfSignedCert(t *testing.T, dir string) (string, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agentsec-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("cannot add test cert to pool")
	}
	return certPath, keyPath, pool
}

func TestServeTLSAndHSTS(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	dir := t.TempDir()
	certPath, keyPath, pool := writeSelfSignedCert(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- ServeWithOptions(ctx, Options{Addr: "127.0.0.1:0", Auth: mcpserver.NewSingleToken(testToken), TLSCertFile: certPath, TLSKeyFile: keyPath}, srv, func(a net.Addr) { ready <- a })
	}()
	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("TLS serve exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("TLS server not ready")
	}
	base := "https://" + addr.String()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/healthz", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("TLS healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Errorf("TLS healthz = %d %s", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Errorf("TLS version = %+v", resp.TLS)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("HSTS header = %q", got)
	}
	// The token-protected API works over TLS too.
	req, _ = http.NewRequest(http.MethodGet, base+"/api/tools", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("TLS api: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("TLS /api/tools = %d", resp.StatusCode)
	}
	// Plain HTTP against the TLS port must not succeed.
	plainClient := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	if r, err := plainClient.Get("http://" + addr.String() + "/healthz"); err == nil {
		defer r.Body.Close()
		if r.StatusCode == http.StatusOK {
			t.Error("plain HTTP GET succeeded against TLS listener")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("TLS serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TLS server did not shut down")
	}

	// Invalid TLS flag combinations fail before serving.
	if err := ServeWithOptions(context.Background(), Options{Addr: "127.0.0.1:0", TLSCertFile: certPath}, srv, nil); err == nil || !strings.Contains(err.Error(), "together") {
		t.Errorf("cert without key err = %v", err)
	}
	if err := ServeWithOptions(context.Background(), Options{Addr: "127.0.0.1:0", TLSCertFile: filepath.Join(dir, "missing.pem"), TLSKeyFile: keyPath}, srv, nil); err == nil {
		t.Error("missing cert file should error")
	}
	// HSTS is not sent over plain HTTP.
	ts := httptest.NewServer(Handler(srv, ""))
	defer ts.Close()
	if resp, _ := do(t, noProxyClient(), http.MethodGet, ts.URL+"/healthz", "", "", "", ""); resp.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("plain HTTP sent HSTS: %q", resp.Header.Get("Strict-Transport-Security"))
	}
}
